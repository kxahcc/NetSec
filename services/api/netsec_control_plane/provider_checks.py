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
    if provider_id.startswith("local:"):
        return _local_reachability(provider_id)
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
    if provider_id.startswith("local:"):
        return _local_usability(provider_id, keys)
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


def _local_endpoint(tool_id: str) -> tuple[str, str, dict[str, Any]]:
    """Return (kind, address, config) for a local tool from the runtime defaults."""

    from .credential_providers import _local_tool_defaults

    config = (_local_tool_defaults() or {}).get(tool_id) or {}
    if tool_id == "metasploit":
        host = str(config.get("host") or "127.0.0.1")
        port = int(config.get("port") or 55552)
        return "tcp", f"{host}:{port}", config
    return "http", str(config.get("base_url") or ""), config


def _local_reachability(provider_id: str) -> dict[str, Any]:
    import socket

    tool_id = provider_id.split(":", 1)[1]
    kind, address, config = _local_endpoint(tool_id)
    if not bool(config.get("enabled", tool_id != "burp")):
        # A disabled tool is not "unreachable": nothing is supposed to answer.
        return _result(provider_id, "reachable", "disabled", f"{tool_id} is disabled in the runtime configuration")
    if not address:
        return _result(provider_id, "reachable", "unknown", "no local address configured")
    if kind == "tcp":
        host, _, port_text = address.partition(":")
        try:
            with socket.create_connection((host, int(port_text or 0)), timeout=_TIMEOUT):
                return _result(provider_id, "reachable", "ok", f"tcp {address} accepted")
        except Exception as exc:  # noqa: BLE001 - a refused connection is the answer
            return _result(provider_id, "reachable", "failed", f"{type(exc).__name__}: {exc}")
    try:
        status, _ = _get(address, headers={"Accept": "application/json"})
    except urllib.error.HTTPError as exc:
        return _result(provider_id, "reachable", "ok", f"HTTP {exc.code}")
    except Exception as exc:  # noqa: BLE001 - network failure is the answer
        return _result(provider_id, "reachable", "failed", f"{type(exc).__name__}: {exc}")
    return _result(provider_id, "reachable", "ok", f"HTTP {status}")


def _local_usability(provider_id: str, keys: dict[str, str]) -> dict[str, Any]:
    import urllib.parse

    tool_id = provider_id.split(":", 1)[1]
    kind, address, config = _local_endpoint(tool_id)
    if not bool(config.get("enabled", tool_id != "burp")):
        return _result(provider_id, "usable", "disabled", f"{tool_id} is disabled in the runtime configuration")
    if tool_id == "zap" and address:
        key = keys.get("NETSEC_ZAP_API_KEY") or str(config.get("api_key") or "")
        url = address.rstrip("/") + "/JSON/core/view/version/"
        if key:
            url += "?apikey=" + urllib.parse.quote(key, safe="")
        try:
            status, body = _get(url)
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code}"
            if exc.code in {401, 403}:
                detail += " (ZAP rejected the API key)"
            return _result(provider_id, "usable", "failed", detail)
        except Exception as exc:  # noqa: BLE001 - network failure is the answer
            return _result(provider_id, "usable", "failed", f"{type(exc).__name__}: {exc}")
        return _result(provider_id, "usable", "usable" if status == 200 else "failed", f"HTTP {status} {body[:120]}")
    if tool_id == "metasploit":
        password = keys.get("MSF_RPC_PASS") or str(config.get("password") or "")
        username = str(config.get("username") or "msf")
        if kind != "tcp":
            return _result(provider_id, "usable", "unknown", "no RPC endpoint configured")
        payload = json.dumps(
            {"jsonrpc": "2.0", "method": "auth.login", "id": 1, "params": [username, password]}
        ).encode("utf-8")
        host, _, port_text = address.partition(":")
        url = f"http://{host}:{port_text or 55552}{str(config.get('uri') or '/api/')}"
        # The RPC can be busy.  A socket timeout alone did not bound the call in
        # practice (a live check hung the operator's button for a minute), so the
        # probe runs in a worker and is hard-capped here: a busy service is a
        # fact to report, not a reason to spin.
        from concurrent.futures import ThreadPoolExecutor
        from concurrent.futures import TimeoutError as FutureTimeoutError

        def _rpc_auth() -> str:
            request = urllib.request.Request(
                url, data=payload, method="POST", headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.read().decode("utf-8", errors="replace")[:200]

        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                body = pool.submit(_rpc_auth).result(timeout=6)
            except FutureTimeoutError:
                return _result(
                    provider_id, "usable", "failed", "RPC did not answer within 6s (service busy or not ready)"
                )
            except Exception as exc:  # noqa: BLE001 - failure to authenticate is the answer
                return _result(provider_id, "usable", "failed", f"{type(exc).__name__}: {exc}")
        accepted = '"result":true' in body.replace(" ", "") or '"result": true' in body
        return _result(provider_id, "usable", "usable" if accepted else "failed", f"auth.login {body[:120]}")
    return _result(
        provider_id,
        "usable",
        "unknown",
        "no built-in usability probe for this local tool (its REST interface usually needs no key)",
    )


def keys_for(provider_id: str, *, configured: dict[str, str]) -> dict[str, str]:
    """Return only the keys this provider needs, from a decrypted name->value map."""

    return {name: configured.get(name, "") for name in _provider_keys(provider_id)}


def _provider_keys(provider_id: str) -> tuple[str, ...]:
    from .credential_providers import PROVIDERS

    provider = PROVIDERS.get(provider_id)
    return tuple(provider.keys) if provider else ()


def dump(value: Any) -> str:  # pragma: no cover - debugging helper
    return json.dumps(value, ensure_ascii=False)
