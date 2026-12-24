from __future__ import annotations

import base64
import binascii
import re
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.tools.capability_pack_support import bounded_int, descriptor, load_text_input
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


LDIF_ENTRY_LIMIT = 200
LDIF_ATTRIBUTE_LIMIT = 256
LDIF_VALUES_PER_ATTRIBUTE = 64
LDIF_VALUE_BUDGET = 5000
LDIF_VALUE_CHARS = 2000
LDIF_ERROR_LIMIT = 100
_ATTRIBUTE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(?:;[A-Za-z0-9_.=-]+)*$")
_SENSITIVE_ATTRIBUTES = {
    "dbcspwd",
    "krb5key",
    "lmpwdhistory",
    "lmntpwdhistory",
    "mslapsencryptedpassword",
    "mslapspassword",
    "mslapsprivatekey",
    "msmcsadmpwd",
    "ntpwdhistory",
    "supplementalcredentials",
    "unicodepwd",
    "userpassword",
}
_SENSITIVE_SUFFIXES = (
    "credential",
    "credentials",
    "passwd",
    "password",
    "privatekey",
    "pwd",
    "pwdhistory",
    "secret",
    "token",
)


def _normalize_attribute(name: str) -> str:
    return str(name).strip().casefold()


def _sensitive_attribute(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", _normalize_attribute(name))
    return normalized in _SENSITIVE_ATTRIBUTES or normalized.endswith(
        _SENSITIVE_SUFFIXES
    )


def _unfold_lines(text: str) -> tuple[list[tuple[int, str]], list[str]]:
    unfolded: list[tuple[int, str]] = []
    errors: list[str] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if number % 1024 == 0:
            raise_if_deadline_expired()
        if raw.startswith(" "):
            if not unfolded:
                errors.append(f"continuation without a preceding line at line {number}")
                continue
            previous_number, previous = unfolded[-1]
            unfolded[-1] = (previous_number, previous + raw[1:])
            continue
        unfolded.append((number, raw))
    return unfolded, errors


def _decode_value(
    raw: str,
    *,
    base64_encoded: bool,
    max_chars: int = LDIF_VALUE_CHARS,
) -> tuple[Any, str | None, bool]:
    if not base64_encoded:
        return raw[:max_chars], None, len(raw) > max_chars
    compact = "".join(raw.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        return None, f"invalid base64 value: {type(exc).__name__}", False
    try:
        text = decoded.decode("utf-8")
        return text[:max_chars], None, len(text) > max_chars
    except UnicodeDecodeError:
        return (
            {
                "encoding": "base64",
                "bytes": len(decoded),
                "preview": base64.b64encode(decoded[:64]).decode("ascii"),
                "truncated": len(decoded) > 64,
            },
            None,
            len(decoded) > 64,
        )


def _split_ldif_records(
    unfolded: list[tuple[int, str]],
) -> tuple[list[list[tuple[int, str, str]]], list[str]]:
    records: list[list[tuple[int, str, str]]] = []
    current: list[tuple[int, str, str]] = []
    errors: list[str] = []
    for number, line in unfolded:
        if number % 1024 == 0:
            raise_if_deadline_expired()
        if not line.strip():
            if current:
                records.append(current)
                current = []
            continue
        if line.lstrip().startswith("#") or line.strip() == "-":
            continue
        if ":" not in line:
            errors.append(f"missing attribute delimiter at line {number}")
            continue
        name, raw_value = line.split(":", 1)
        if not _ATTRIBUTE_NAME.match(name):
            errors.append(f"invalid attribute name at line {number}")
            continue
        mode = "text"
        if raw_value.startswith(":"):
            mode = "base64"
            raw_value = raw_value[1:]
        elif raw_value.startswith("<"):
            mode = "url"
            raw_value = raw_value[1:]
        if raw_value.startswith(" "):
            raw_value = raw_value[1:]
        current.append((number, f"{_normalize_attribute(name)}|{mode}", raw_value))
    if current:
        records.append(current)
    return records, errors


def _parse_record(
    record: list[tuple[int, str, str]],
    *,
    budget: dict[str, int],
) -> tuple[dict[str, Any] | None, list[str], bool]:
    errors: list[str] = []
    values: dict[str, list[Any]] = {}
    dn = ""
    change_type = ""
    control_lines: list[str] = []
    truncated = False
    for number, encoded_key, raw_value in record:
        attribute, _, mode = encoded_key.partition("|")
        if attribute == "dn":
            if dn:
                errors.append(f"duplicate dn at line {number}")
            if mode == "url":
                errors.append(f"dn URL value is not supported at line {number}")
                continue
            decoded, error, value_truncated = _decode_value(
                raw_value,
                base64_encoded=mode == "base64",
                max_chars=2048,
            )
            truncated = truncated or value_truncated
            if error:
                errors.append(f"{error} at line {number}")
                continue
            dn = str(decoded)
            continue
        if attribute == "control":
            if len(raw_value) > 512:
                truncated = True
            control_lines.append(raw_value[:512])
            continue
        if attribute == "changetype":
            if mode == "text":
                change_type = raw_value.strip()[:64].casefold()
                truncated = truncated or len(raw_value.strip()) > 64
            else:
                decoded, error, value_truncated = _decode_value(
                    raw_value,
                    base64_encoded=True,
                    max_chars=64,
                )
                truncated = truncated or value_truncated
                if error:
                    errors.append(f"{error} at line {number}")
                else:
                    change_type = str(decoded).strip().casefold()
            continue
        sensitive = _sensitive_attribute(attribute)
        if mode == "url":
            if sensitive:
                value: Any = {
                    "redacted": True,
                    "length": len(raw_value),
                }
            else:
                value = {"url": raw_value[:512], "loaded": False}
                truncated = truncated or len(raw_value) > 512
        elif sensitive and mode == "base64":
            compact = "".join(raw_value.split())
            try:
                decoded_bytes = base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError) as exc:
                errors.append(
                    f"invalid base64 value: {type(exc).__name__} at line {number}"
                )
                continue
            value = {"redacted": True, "length": len(decoded_bytes)}
        elif sensitive:
            value = {"redacted": True, "length": len(raw_value)}
        else:
            decoded, error, value_truncated = _decode_value(
                raw_value,
                base64_encoded=mode == "base64",
            )
            truncated = truncated or value_truncated
            if error:
                errors.append(f"{error} at line {number}")
                continue
            value = decoded
        if attribute not in values and len(values) >= LDIF_ATTRIBUTE_LIMIT:
            truncated = True
            continue
        attribute_values = values.setdefault(attribute, [])
        if len(attribute_values) >= LDIF_VALUES_PER_ATTRIBUTE:
            truncated = True
            continue
        if budget["remaining"] <= 0:
            truncated = True
            continue
        attribute_values.append(value)
        budget["remaining"] -= 1

    if not dn:
        if control_lines:
            if values or change_type:
                errors.append("LDIF record has attributes but no dn attribute")
                return None, errors, truncated
            return {"controls": control_lines}, errors, truncated
        errors.append("LDIF record has no dn attribute")
        return None, errors, truncated
    object_classes = sorted(
        {
            str(item).strip()
            for item in values.get("objectclass", ())
            if isinstance(item, str) and item.strip()
        }
    )[:LDIF_ATTRIBUTE_LIMIT]
    return (
        {
            "dn": dn[:2048],
            "change_type": change_type,
            "object_classes": object_classes,
            "attributes": values,
            **({"controls": control_lines} if control_lines else {}),
        },
        errors,
        truncated,
    )


def inspect_ldif(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        label="LDIF directory export",
    )
    limit = bounded_int(arguments, "limit", default=LDIF_ENTRY_LIMIT, minimum=1, maximum=1000)
    unfolded, errors = _unfold_lines(text)
    records, split_errors = _split_ldif_records(unfolded)
    errors.extend(split_errors)
    entries: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    entries_seen = 0
    budget = {"remaining": LDIF_VALUE_BUDGET}
    truncated = False
    for record_index, record in enumerate(records):
        if record_index % 128 == 0:
            raise_if_deadline_expired()
        parsed, record_errors, record_truncated = _parse_record(
            record,
            budget=budget,
        )
        errors.extend(record_errors)
        truncated = truncated or record_truncated
        if parsed is None:
            continue
        if "dn" not in parsed:
            controls.append(parsed)
            continue
        entries_seen += 1
        if len(entries) < limit:
            entries.append(parsed)
        else:
            truncated = True
    object_class_counts: Counter[str] = Counter()
    attribute_counts: Counter[str] = Counter()
    for entry in entries:
        for object_class in entry.get("object_classes", ()):
            object_class_counts[str(object_class).casefold()] += 1
        for attribute, values in entry.get("attributes", {}).items():
            attribute_counts[str(attribute)] += len(values)
    payload = {
        "source": source,
        "entry_count": entries_seen,
        "entries": entries,
        "control_records": controls[:64],
        "object_class_counts": dict(sorted(object_class_counts.items())),
        "attribute_value_counts": dict(
            sorted(attribute_counts.items(), key=lambda item: (-item[1], item[0]))[:128]
        ),
        "parse_errors": errors[:LDIF_ERROR_LIMIT],
        "limits": {
            "entry_limit": limit,
            "attribute_limit": LDIF_ATTRIBUTE_LIMIT,
            "values_per_attribute": LDIF_VALUES_PER_ATTRIBUTE,
            "value_budget": LDIF_VALUE_BUDGET,
        },
        "truncated": bool(truncated or len(errors) > LDIF_ERROR_LIMIT),
    }
    return {
        "kind": "ad_ldif_directory",
        "status": "ok",
        "summary": f"parsed {len(entries)} LDIF entr{'y' if len(entries) == 1 else 'ies'}",
        "payload": payload,
    }


def build_ad_ldif_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_ldif(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="host-ad-ldif",
            domains=("host", "ad", "ldap", "directory"),
            description="Structured LDIF directory export parsing with sensitive-attribute redaction.",
            capabilities=(
                descriptor(
                    "ad.ldap.ldif.inspect",
                    ("host", "ad", "ldap", "directory"),
                    "Parse bounded LDIF records into DNs, object classes, attributes and change metadata while redacting sensitive attributes.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 1000},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "ad.ldap.ldif.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
