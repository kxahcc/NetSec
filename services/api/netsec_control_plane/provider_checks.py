"""Reachability and usability checks for credential providers.

Two separate questions, because they fail differently: *reachable* (can this
host answer at all) and *usable* (does the configured key actually work).  A
provider with no built-in usable probe reports that honestly instead of
pretending the key was verified.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

_TIMEOUT = 8


def _get(url: str, headers: dict[str, str] | None = None, timeout: int = _TIMEOUT):
    request = urllib.request.Request(url, method="GET", headers=headers or {})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", errors="replace")[:600]
        return int(getattr(response, "status", 0) or 0), body


def _nvd(keys: dict[str, str]) -> tuple[str, str]:
    headers = {"Accept": "application/json"}
    if keys.get("NVD_API_KEY"):
        headers["apiKey"] = keys["NVD_API_KEY"]
    status, _ = _get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773",
        headers,
    )
    return ("usable" if status == 200 else "failed"), f"HTTP {status}"


def _github(keys: dict[str, str]) -> tuple[str, str]:
    token = keys.get("GITHUB_TOKEN", "")
    if not token:
        return "no_key", "GITHUB_TOKEN is not configured"
    status, body = _get("https://api.github.com/rate_limit", {"Authorization": f"Bearer {token}"})
    return ("usable" if status == 200 else "failed"), f"HTTP {status} {body[:120]}"


def _shodan(keys: dict[str, str]) -> tuple[str, str]:
    key = keys.get("SHODAN_API_KEY", "")
    if not key:
        return "no_key", "SHODAN_API_KEY is not configured"
    status, body = _get(f"https://api.shodan.io/api-info?key={key}")
    return ("usable" if status == 200 else "failed"), f"HTTP {status} {body[:120]}"


def _virustotal(keys: dict[str, str]) -> tuple[str, str]:
    key = keys.get("VT_API_KEY", "")
    if not key:
        return "no_key", "VT_API_KEY is not configured"
    status, body = _get("https://www.virustotal.com/api/v3/users/current", {"x-apikey": key})
    return ("usable" if status == 200 else "failed"), f"HTTP {status} {body[:120]}"


def _securitytrails(keys: dict[str, str]) -> tuple[str, str]:
    key = keys.get("ST_API_KEY", "")
    if not key:
        return "no_key", "ST_API_KEY is not configured"
    status, body = _get("https://api.securitytrails.com/v1/ping", {"APIKEY": key})
    return ("usable" if status in {200, 204} else "failed"), f"HTTP {status} {body[:120]}"


USABLE_PROBES: dict[str, Callable[[dict[str, str]], tuple[str, str]]] = {
    "nvd": _nvd,
    "github": _github,
    "shodan": _shodan,
    "virustotal": _virustotal,
    "securitytrails": _securitytrails,
}

REACHABLE_TARGETS: dict[str, str] = {
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773",
    "github": "https://api.github.com/",
    "shodan": "https://api.shodan.io/",
    "virustotal": "https://www.virustotal.com/",
    "securitytrails": "https://api.securitytrails.com/",
    "censys": "https://search.censys.io/",
    "vulncheck": "https://api.vulncheck.com/",
    "vulners": "https://vulners.com/",
    "attackerkb": "https://attackerkb.com/",
}


def check_reachability(provider_id: str) -> dict[str, Any]:
    target = REACHABLE_TARGETS.get(provider_id)
    if not target:
        return _result(provider_id, "reachable", "unknown", "no reachability target configured")
    try:
        status, _ = _get(target, headers={"Accept": "application/json"}, timeout=_TIMEOUT)
    except urllib.error.HTTPError as exc:
        # An HTTP error still proves the host answered.
        return _result(provider_id, "reachable", "ok", f"HTTP {exc.code}")
    except Exception as exc:  # noqa: BLE001 - network failure is the answer
        return _result(provider_id, "reachable", "failed", f"{type(exc).__name__}: {exc}")
    return _result(provider_id, "reachable", "ok", f"HTTP {status}")


def check_usability(provider_id: str, keys: dict[str, str]) -> dict[str, Any]:
    probe = USABLE_PROBES.get(provider_id)
    if probe is None:
        return _result(
            provider_id,
            "usable",
            "unknown",
            "no built-in usability probe; provide one in the connector declaration to verify this key",
        )
    try:
        verdict, detail = probe(keys)
    except urllib.error.HTTPError as exc:
        detail = f"HTTP {exc.code}"
        if exc.code in {401, 403}:
            detail += " (credential rejected)"
        return _result(provider_id, "usable", "failed", detail)
    except Exception as exc:  # noqa: BLE001 - network failure is the answer
        return _result(provider_id, "usable", "failed", f"{type(exc).__name__}: {exc}")
    return _result(provider_id, "usable", verdict, detail)


def _result(provider_id: str, kind: str, status: str, detail: str) -> dict[str, Any]:
    return {
        "provider_id": provider_id,
        "kind": kind,
        "status": status,
        "detail": str(detail)[:300],
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def keys_for(provider_id: str, *, configured: dict[str, str]) -> dict[str, str]:
    """Return only the keys this provider needs, from a decrypted name->value map."""

    return {name: configured.get(name, "") for name in _provider_keys(provider_id)}


def _provider_keys(provider_id: str) -> tuple[str, ...]:
    from .credential_providers import PROVIDERS

    provider = PROVIDERS.get(provider_id)
    return tuple(provider.keys) if provider else ()


def dump(value: Any) -> str:  # pragma: no cover - debugging helper
    return json.dumps(value, ensure_ascii=False)
