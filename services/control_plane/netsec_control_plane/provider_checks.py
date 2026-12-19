"""Reachability and usability checks for credential providers.

Two separate questions, because they fail differently: *reachable* (can this
host answer at all) and *usable* (does the configured key actually work).  A
provider with no built-in usable probe reports that honestly instead of
pretending the key was verified.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_TIMEOUT = 8


def _get(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = _TIMEOUT,
    *,
    method: str = "GET",
    data: bytes | None = None,
):
    request = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", errors="replace")[:600]
        return int(getattr(response, "status", 0) or 0), body


@dataclass(frozen=True)
class ProbeSpec:
    """How to prove that a configured credential actually works.

    The shape is data, not code, so a new service can declare its own probe
    without touching the check runner -- and so an operator can correct a
    drifted vendor endpoint from ``runtime/config/provider-probes.yaml``
    instead of editing the control plane.

    ``auth`` is one of:

    * ``none``   - no credential is sent (a public read that still proves the
      service answered).
    * ``bearer`` - ``Authorization: Bearer <key>``.
    * ``header`` - ``<header_name>: <key>``.
    * ``query``  - ``<header_name>=<key>`` appended to the URL query string.
    * ``basic``  - HTTP Basic with ``key_refs[0]`` as the user and
      ``key_refs[1]`` as the password (Censys-style API ID + Secret pairs).
    * ``basic_token`` - HTTP Basic with the single key as the user and an empty
      password (the common "personal API key" shape).

    ``unknown_statuses`` exists so an endpoint-shape mismatch (404/405) is
    reported as *unknown* rather than as a rejected credential: a wrong path
    must never make a good key look bad.
    """

    url: str
    method: str = "GET"
    auth: str = "none"
    header_name: str = ""
    key_refs: tuple[str, ...] = ()
    required_keys: tuple[str, ...] = ()
    expect_statuses: tuple[int, ...] = (200,)
    unknown_statuses: tuple[int, ...] = (404, 405)
    body_must_match: str = ""
    body_fail_match: str = ""
    body: bytes | None = None
    header_extra: tuple[tuple[str, str], ...] = ()
    notes: str = ""


def _spec(
    url: str,
    *,
    auth: str = "none",
    header_name: str = "",
    key_refs: tuple[str, ...] = (),
    required_keys: tuple[str, ...] | None = None,
    expect_statuses: tuple[int, ...] = (200,),
    unknown_statuses: tuple[int, ...] = (404, 405),
    body_must_match: str = "",
    body_fail_match: str = "",
    method: str = "GET",
    body: bytes | None = None,
    header_extra: tuple[tuple[str, str], ...] = (),
    notes: str = "",
) -> ProbeSpec:
    return ProbeSpec(
        url=url,
        method=method,
        auth=auth,
        header_name=header_name,
        key_refs=key_refs,
        # An explicit empty tuple means "this probe works without a credential"
        # (NVD answers unauthenticated, rate-limited).  Only ``None`` inherits
        # "every referenced key is required".
        required_keys=key_refs if required_keys is None else required_keys,
        expect_statuses=expect_statuses,
        unknown_statuses=unknown_statuses,
        body_must_match=body_must_match,
        body_fail_match=body_fail_match,
        body=body,
        header_extra=header_extra,
        notes=notes,
    )


# Built-in probes.  A service with no entry here reports ``unknown`` for
# usability -- never a green "usable" and never a red "failed", because the
# control plane has no evidence either way.
BUILTIN_PROBES: dict[str, ProbeSpec] = {
    # NVD answers without a key (rate-limited); a configured key is attached
    # when present, so the probe verifies the key without requiring one.
    "nvd": _spec(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773",
        auth="header",
        header_name="apiKey",
        key_refs=("NVD_API_KEY",),
        required_keys=(),
        header_extra=(("Accept", "application/json"),),
    ),
    "github": _spec(
        "https://api.github.com/rate_limit",
        auth="bearer",
        key_refs=("GITHUB_TOKEN",),
        header_extra=(("Accept", "application/vnd.github+json"),),
    ),
    "shodan": _spec(
        "https://api.shodan.io/api-info",
        auth="query",
        header_name="key",
        key_refs=("SHODAN_API_KEY",),
    ),
    "virustotal": _spec(
        "https://www.virustotal.com/api/v3/users/current",
        auth="header",
        header_name="x-apikey",
        key_refs=("VT_API_KEY",),
    ),
    "securitytrails": _spec(
        "https://api.securitytrails.com/v1/ping",
        auth="header",
        header_name="APIKEY",
        key_refs=("ST_API_KEY",),
        expect_statuses=(200, 204),
    ),
    # Censys pairs an API ID with a Secret over HTTP Basic on the v2 account
    # route -- the shape the CENSYS_API_ID/CENSYS_API_SECRET pair belongs to.
    "censys": _spec(
        "https://search.censys.io/api/v2/account",
        auth="basic",
        key_refs=("CENSYS_API_ID", "CENSYS_API_SECRET"),
    ),
    # VulnCheck issues a single bearer token for the v3 index API.
    "vulncheck": _spec(
        "https://api.vulncheck.com/v3/index/vulncheck-kev?limit=1",
        auth="bearer",
        key_refs=("VULNCHECK_API_KEY",),
    ),
    # Vulners answers 200 with an error document for a rejected apiKey, so the
    # verdict is "failed only on explicit evidence of failure" and otherwise
    # trusts the HTTP 200.
    "vulners": _spec(
        "https://vulners.com/api/v3/search/lucene/",
        auth="query",
        header_name="apiKey",
        key_refs=("VULNERS_API_KEY",),
        method="POST",
        body=json.dumps({"query": "type:cve", "size": 1}).encode("utf-8"),
        header_extra=(("Content-Type", "application/json"),),
        body_fail_match=r'"result"\s*:\s*"error"|invalid\s*api\s*key',
        notes="Vulners returns HTTP 200 even for a rejected key; only an explicit error body is a failure.",
    ),
    # AttackerKB is intentionally undeclared: the account authenticates with a
    # pair of values, and the single ATTACKERKB_API_KEY modelling cannot be
    # proven correct from the control plane.  Declare it in
    # runtime/config/provider-probes.yaml once the account shape is confirmed.
}


def _provider_probe_override_paths() -> tuple[Path, Path]:
    repo_root = Path(__file__).resolve().parents[3]
    defaults = repo_root / "configs" / "shared" / "provider-probes.yaml"
    runtime = repo_root / "runtime" / "config" / "provider-probes.yaml"
    return defaults, runtime


_PROBE_OVERRIDE_CACHE: tuple[float, dict[str, Any]] | None = None


def _load_probe_overrides(*, force: bool = False) -> dict[str, Any]:
    """Merge operator probe declarations over the built-in table.

    Both files are optional.  A declaration with ``enabled: false`` removes a
    built-in probe, which is how an operator says "stop guessing about this
    service" without shipping a code change.
    """

    import yaml

    global _PROBE_OVERRIDE_CACHE
    defaults_path, runtime_path = _provider_probe_override_paths()
    signature = tuple(
        (str(path), path.stat().st_mtime_ns if path.exists() else 0)
        for path in (defaults_path, runtime_path)
    )
    if not force and _PROBE_OVERRIDE_CACHE is not None and _PROBE_OVERRIDE_CACHE[0] == signature:
        return _PROBE_OVERRIDE_CACHE[1]
    merged: dict[str, Any] = {}
    for path in (defaults_path, runtime_path):
        if not path.exists():
            continue
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, ValueError):
            continue
        probes = payload.get("probes") if isinstance(payload, dict) else None
        if isinstance(probes, dict):
            merged.update({str(key): value for key, value in probes.items()})
    _PROBE_OVERRIDE_CACHE = (signature, merged)
    return merged


def _coerce_overridden_spec(provider_id: str, raw: Any) -> ProbeSpec | None:
    if raw is False or raw is None:
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("enabled") is False:
        return None
    base = BUILTIN_PROBES.get(provider_id, ProbeSpec(url=""))
    url = str(raw.get("url") or base.url or "")
    if not url:
        return None

    def _int_tuple(value: Any, fallback: tuple[int, ...]) -> tuple[int, ...]:
        if value is None:
            return fallback
        if isinstance(value, int):
            return (int(value),)
        if isinstance(value, (list, tuple)):
            try:
                return tuple(int(item) for item in value)
            except (TypeError, ValueError):
                return fallback
        return fallback

    def _str_tuple(value: Any, fallback: tuple[str, ...]) -> tuple[str, ...]:
        if value is None:
            return fallback
        if isinstance(value, str):
            return tuple(item.strip() for item in value.split(",") if item.strip())
        if isinstance(value, (list, tuple)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        return fallback

    body_text = raw.get("body")
    return replace(
        base,
        url=url,
        method=str(raw.get("method") or base.method or "GET").upper(),
        auth=str(raw.get("auth") or base.auth or "none"),
        header_name=str(raw.get("header_name") or base.header_name or ""),
        key_refs=_str_tuple(raw.get("key_refs"), base.key_refs),
        required_keys=_str_tuple(raw.get("required_keys"), base.required_keys),
        expect_statuses=_int_tuple(raw.get("expect_statuses"), base.expect_statuses),
        unknown_statuses=_int_tuple(raw.get("unknown_statuses"), base.unknown_statuses),
        body_must_match=str(raw.get("body_must_match") or base.body_must_match or ""),
        body_fail_match=str(raw.get("body_fail_match") or base.body_fail_match or ""),
        body=body_text.encode("utf-8") if isinstance(body_text, str) else base.body,
        notes=str(raw.get("notes") or base.notes or ""),
        header_extra=base.header_extra,
    )


def probe_spec_for(provider_id: str) -> ProbeSpec | None:
    """Return the effective usability probe for a provider, if one is declared."""

    overrides = _load_probe_overrides()
    if provider_id in overrides:
        return _coerce_overridden_spec(provider_id, overrides[provider_id])
    return BUILTIN_PROBES.get(provider_id)


def _probe_unavailable_keys(spec: ProbeSpec, keys: dict[str, str]) -> tuple[str, ...]:
    return tuple(name for name in spec.required_keys if not str(keys.get(name) or "").strip())


def _apply_probe_auth(
    spec: ProbeSpec,
    keys: dict[str, str],
    url: str,
    headers: dict[str, str],
) -> tuple[str, dict[str, str]]:
    auth = (spec.auth or "none").lower()
    if auth == "none":
        return url, headers
    if auth == "bearer":
        token = str(keys.get(spec.key_refs[0], "") if spec.key_refs else "").strip()
        if not token:
            return url, headers
        headers["Authorization"] = f"Bearer {token}"
        return url, headers
    if auth == "header":
        value = str(keys.get(spec.key_refs[0], "") if spec.key_refs else "").strip()
        if not value:
            return url, headers
        headers[spec.header_name or "Authorization"] = value
        return url, headers
    if auth == "query":
        value = str(keys.get(spec.key_refs[0], "") if spec.key_refs else "").strip()
        if not value:
            return url, headers
        separator = "&" if urllib.parse.urlparse(url).query else "?"
        return f"{url}{separator}{urllib.parse.quote(spec.header_name or 'key', safe='')}={urllib.parse.quote(value, safe='')}", headers
    if auth == "basic":
        user = str(keys.get(spec.key_refs[0], "") if len(spec.key_refs) > 0 else "").strip()
        password = str(keys.get(spec.key_refs[1], "") if len(spec.key_refs) > 1 else "").strip()
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
        return url, headers
    if auth == "basic_token":
        user = str(keys.get(spec.key_refs[0], "") if spec.key_refs else "").strip()
        token = base64.b64encode(f"{user}:".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
        return url, headers
    return url, headers


def _run_probe(spec: ProbeSpec, keys: dict[str, str]) -> tuple[str, str]:
    missing = _probe_unavailable_keys(spec, keys)
    if missing:
        return "no_key", f"{', '.join(missing)} is not configured"
    headers = {"Accept": "application/json", **dict(spec.header_extra)}
    url, headers = _apply_probe_auth(spec, keys, spec.url, headers)
    try:
        status, body = _get(url, headers, method=spec.method, data=spec.body)
    except urllib.error.HTTPError as exc:
        if exc.code in spec.unknown_statuses:
            return (
                "unknown",
                f"HTTP {exc.code}: the declared probe endpoint shape did not match this service",
            )
        detail = f"HTTP {exc.code}"
        if exc.code in {401, 403}:
            detail += " (credential rejected)"
        return "failed", detail
    if spec.body_fail_match and re.search(spec.body_fail_match, body, re.IGNORECASE | re.DOTALL):
        return "failed", f"HTTP {status} (service rejected the credential)"
    if spec.body_must_match and not re.search(
        spec.body_must_match, body, re.IGNORECASE | re.DOTALL
    ):
        return "unknown", f"HTTP {status} but the declared response marker was absent"
    return ("usable" if status in spec.expect_statuses else "failed"), f"HTTP {status} {body[:120]}" if body else f"HTTP {status}"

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
    try:
        spec = probe_spec_for(provider_id)
    except Exception as exc:  # noqa: BLE001 - a broken override must not hide the check
        return _result(
            provider_id,
            "usable",
            "unknown",
            f"probe declaration could not be read: {type(exc).__name__}: {exc}"[:200],
        )
    if spec is None:
        return _result(
            provider_id,
            "usable",
            "unknown",
            "no usability probe is declared for this service; declare one in "
            "configs/shared/provider-probes.yaml or runtime/config/provider-probes.yaml to verify the key",
        )
    try:
        verdict, detail = _run_probe(spec, keys)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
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
        if not password:
            return _result(provider_id, "usable", "no_key", "MSF_RPC_PASS is not configured")
        # Probe through the *same client the adapters use*.  Metasploit's RPC is
        # MessagePack (``Content-Type: binary/message-pack``, body
        # ``["auth.login", user, password]``); an earlier hand-rolled JSON-RPC
        # request made msfrpcd answer ``500 Invalid Content Type``, which the
        # console then reported as a credential/verification failure.  A probe
        # that does not speak the adapter's protocol is not evidence.
        from concurrent.futures import ThreadPoolExecutor
        from concurrent.futures import TimeoutError as FutureTimeoutError

        from agent.integrations.metasploit import (
            MetasploitRPCClient,
            MetasploitRPCConfig,
            MetasploitRPCError,
            MetasploitRPCUnavailable,
        )

        rpc_config = MetasploitRPCConfig(
            host=str(config.get("host") or "127.0.0.1"),
            port=int(config.get("port") or 55552),
            ssl=bool(config.get("ssl", False)),
            uri=str(config.get("uri") or "/api/"),
            username=username,
            password=password,
        )

        def _rpc_auth() -> str:
            client = MetasploitRPCClient(rpc_config)
            return client.login()

        # The RPC can be busy; the worker keeps the operator's button bounded.
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                token = pool.submit(_rpc_auth).result(timeout=8)
            except FutureTimeoutError:
                return _result(
                    provider_id, "usable", "failed", "RPC did not answer within 8s (service busy or not ready)"
                )
            except MetasploitRPCUnavailable as exc:
                return _result(provider_id, "usable", "failed", f"RPC unreachable: {exc}")
            except MetasploitRPCError as exc:
                return _result(
                    provider_id, "usable", "failed", f"credential rejected: {str(exc)[:160]}"
                )
            except Exception as exc:  # noqa: BLE001 - failure to authenticate is the answer
                return _result(provider_id, "usable", "failed", f"{type(exc).__name__}: {exc}")
        return _result(
            provider_id,
            "usable",
            "usable" if token else "failed",
            f"auth.login ok via {rpc_config.uri} (message-pack RPC)",
        )
    if tool_id == "burp" and address:
        # The Burp REST API (the same client the adapters use) answers
        # ``GET /burp/status``.  Probing it is what turns "已启用但不知道行不行"
        # into a real verdict: reachable+usable when Burp is running, and a
        # clear failure when it is not.
        key = keys.get("NETSEC_BURP_API_KEY") or str(config.get("api_key") or "")
        url = address.rstrip("/") + "/burp/status"
        headers = {"Accept": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        try:
            status, body = _get(url, headers)
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code}"
            if exc.code in {401, 403}:
                detail += " (Burp rejected the API key)"
            return _result(provider_id, "usable", "failed", detail)
        except Exception as exc:  # noqa: BLE001 - a refused connection is the answer
            return _result(provider_id, "usable", "failed", f"{type(exc).__name__}: {exc}")
        return _result(provider_id, "usable", "usable" if status == 200 else "failed", f"HTTP {status} {body[:120]}")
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
