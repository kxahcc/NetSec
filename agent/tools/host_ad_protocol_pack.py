from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import re
import socket
import ssl
import struct
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.providers.providers import HttpAdapter
from agent.tools.capability_pack_support import bounded_int, bounded_text, descriptor
from agent.tools.capability_packs import CapabilityPack


LDAP_FILTER_LIMIT = 1024
LDAP_ATTRIBUTE_LIMIT = 64
LDAP_ATTRIBUTE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
LDAP_CREDENTIAL_ENV = re.compile(r"^NETSEC_CRED_[A-Z0-9_]{1,96}$")
LDAP_SENSITIVE_ATTRIBUTES = {
    "userpassword",
    "unicodepwd",
    "ms-mcs-admpwd",
    "ms-laps-password",
    "ntsecuritydescriptor",
}
LDAP_DEFAULT_ATTRIBUTES = (
    "cn",
    "sAMAccountName",
    "userPrincipalName",
    "objectClass",
    "servicePrincipalName",
    "userAccountControl",
    "memberOf",
)
KERBEROS_ERROR_NAMES = {
    6: "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    7: "KDC_ERR_S_PRINCIPAL_UNKNOWN",
    12: "KDC_ERR_POLICY",
    18: "KDC_ERR_CLIENT_REVOKED",
    24: "KDC_ERR_PREAUTH_FAILED",
    25: "KDC_ERR_PREAUTH_REQUIRED",
    31: "KRB_AP_ERR_BAD_INTEGRITY",
    32: "KRB_AP_ERR_TKT_EXPIRED",
    37: "KRB_AP_ERR_SKEW",
    52: "KRB_ERR_RESPONSE_TOO_BIG",
}
SMB2_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x02FF: "SMB 2 wildcard",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}
WINRM_IDENTIFY_BODY = (
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">'
    b"<s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"
)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed before the bounded response completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _host_port(value: Any, *, default_port: int, allow_scheme: bool = False) -> tuple[str, int, str]:
    raw = bounded_text(value, 1024).strip()
    if not raw or any(char.isspace() for char in raw):
        raise CapabilityArgumentError("target host:port is invalid")
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise CapabilityArgumentError("target host:port is invalid") from exc
    scheme = parsed.scheme.casefold()
    if scheme and not allow_scheme:
        raise CapabilityArgumentError("target must not include a URL scheme")
    if scheme and scheme not in {"http", "https"}:
        raise CapabilityArgumentError("unsupported target scheme")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CapabilityArgumentError("target must not include credentials, query or fragment")
    if parsed.path not in {"", "/"}:
        raise CapabilityArgumentError("target must not include a path")
    host = (parsed.hostname or "").strip().casefold()
    if not host:
        raise CapabilityArgumentError("target host is required")
    active_port = port or default_port
    if not 1 <= active_port <= 65535:
        raise CapabilityArgumentError("target port is outside 1..65535")
    return host, active_port, scheme


def _der_length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    payload = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(payload)]) + payload


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def _der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER integer must be non-negative")
    if value == 0:
        payload = b"\x00"
    else:
        payload = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if payload[0] & 0x80:
            payload = b"\x00" + payload
    return _der_tlv(0x02, payload)


def _der_explicit(tag_number: int, content: bytes) -> bytes:
    return _der_tlv(0xA0 | tag_number, content)


def _der_sequence(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_principal(name_type: int, names: list[str]) -> bytes:
    name_strings = _der_sequence(
        *[_der_tlv(0x1B, name.encode("utf-8")) for name in names if name]
    )
    return _der_sequence(
        _der_explicit(0, _der_integer(name_type)),
        _der_explicit(1, name_strings),
    )


def _der_bit_string(value: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + value)


def _kerberos_generalized_time(value: dt.datetime) -> bytes:
    return _der_tlv(
        0x18,
        value.astimezone(dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode("ascii"),
    )


def _as_req_packet(*, principal: str, realm: str, nonce: int) -> bytes:
    now = dt.datetime.now(dt.timezone.utc)
    till = now + dt.timedelta(minutes=10)
    req_body = _der_sequence(
        _der_explicit(0, _der_bit_string(b"\x00\x00\x00\x00")),
        _der_explicit(1, _der_principal(1, [principal])),
        _der_explicit(2, _der_tlv(0x1B, realm.encode("utf-8"))),
        _der_explicit(3, _der_principal(2, ["krbtgt", realm])),
        _der_explicit(5, _kerberos_generalized_time(till)),
        _der_explicit(7, _der_integer(nonce)),
        _der_explicit(
            8,
            _der_sequence(_der_integer(18), _der_integer(17), _der_integer(23)),
        ),
    )
    kdc_req = _der_sequence(
        _der_explicit(1, _der_integer(5)),
        _der_explicit(2, _der_integer(10)),
        _der_explicit(4, req_body),
    )
    return _der_tlv(0x6A, kdc_req)


def _parse_der_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise CapabilityArgumentError("DER message is truncated")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise CapabilityArgumentError("DER length is truncated")
    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        octets = length_byte & 0x7F
        if octets == 0 or octets > 4 or offset + octets > len(data):
            raise CapabilityArgumentError("DER length encoding is invalid")
        length = int.from_bytes(data[offset : offset + octets], "big")
        offset += octets
    if length < 0 or offset + length > len(data):
        raise CapabilityArgumentError("DER value is truncated")
    return tag, data[offset : offset + length], offset + length


def _der_children(data: bytes) -> list[tuple[int, bytes]]:
    children: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, value, offset = _parse_der_tlv(data, offset)
        children.append((tag, value))
    return children


def _der_parse_integer(value: bytes) -> int:
    if not value:
        raise CapabilityArgumentError("DER integer is empty")
    return int.from_bytes(value, "big", signed=bool(value[0] & 0x80))


def _kerberos_error_code(error_body: bytes) -> int | None:
    for tag, value in _der_children(error_body):
        if tag != 0xA6:
            continue
        for inner_tag, inner_value in _der_children(value):
            if inner_tag == 0x02:
                return _der_parse_integer(inner_value)
    return None


def _kerberos_preflight_probe(host: str, port: int, *, realm: str, principal: str, timeout: float) -> Mapping[str, Any]:
    nonce = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF or 1
    packet = _as_req_packet(principal=principal, realm=realm, nonce=nonce)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(len(packet).to_bytes(4, "big") + packet)
        length = int.from_bytes(_read_exact(sock, 4), "big")
        if length <= 0 or length > 1024 * 1024:
            return {
                "response_type": "invalid",
                "error_code": None,
                "error_name": "INVALID_MESSAGE_LENGTH",
                "classification": "protocol_error",
                "preauth_required": None,
                "asrep_candidate": False,
            }
        response = _read_exact(sock, length)
    tag, value, _ = _parse_der_tlv(response, 0)
    if tag == 0x6B:
        return {
            "response_type": "AS_REP",
            "error_code": 0,
            "error_name": "OK",
            "classification": "asrep_candidate",
            "preauth_required": False,
            "asrep_candidate": True,
        }
    if tag == 0x7E:
        sequence_tag, sequence_value, _ = _parse_der_tlv(value, 0)
        code = _kerberos_error_code(sequence_value) if sequence_tag == 0x30 else None
        name = KERBEROS_ERROR_NAMES.get(code or -1, "KDC_ERROR")
        if code == 25:
            classification = "preauth_required"
        elif code == 6:
            classification = "principal_not_found"
        else:
            classification = "kerberos_error"
        return {
            "response_type": "KRB_ERROR",
            "error_code": code,
            "error_name": name,
            "classification": classification,
            "preauth_required": code == 25,
            "asrep_candidate": False,
        }
    return {
        "response_type": f"UNKNOWN_TAG_{tag:02x}",
        "error_code": None,
        "error_name": "UNEXPECTED_RESPONSE",
        "classification": "protocol_error",
        "preauth_required": None,
        "asrep_candidate": False,
    }


def _smb2_negotiate_packet(target: str) -> bytes:
    dialects = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
    header = b"\xfeSMB" + struct.pack(
        "<HHIHHIIQIIQ16s",
        64,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        hashlib.sha256(("client:" + target).encode("utf-8")).digest()[:16],
    )
    body = struct.pack(
        "<HHHHI16sIHH",
        36,
        len(dialects),
        1,
        0,
        0,
        hashlib.sha256(("client-guid:" + target).encode("utf-8")).digest()[:16],
        0,
        0,
        0,
    ) + b"".join(struct.pack("<H", dialect) for dialect in dialects)
    message = header + body
    return b"\x00" + len(message).to_bytes(3, "big") + message


def _smb2_negotiate_inspect(host: str, port: int, *, timeout: float) -> Mapping[str, Any]:
    request = _smb2_negotiate_packet(f"{host}:{port}")
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request)
        framing = _read_exact(sock, 4)
        if framing[0] != 0:
            return {
                "protocol": "unknown",
                "protocol_error": "response did not use NetBIOS session framing",
            }
        length = int.from_bytes(framing[1:], "big")
        if length < 64 or length > 1024 * 1024:
            return {
                "protocol": "unknown",
                "protocol_error": "SMB response length is outside the bounded range",
            }
        response = _read_exact(sock, length)
    if len(response) < 64 + 64 or response[:4] != b"\xfeSMB":
        return {
            "protocol": "unknown",
            "protocol_error": "peer did not return an SMB2 negotiate response",
        }
    status = struct.unpack_from("<I", response, 8)[0]
    command = struct.unpack_from("<H", response, 12)[0]
    body = response[64:]
    structure_size = struct.unpack_from("<H", body, 0)[0]
    if command != 0 or structure_size != 65:
        return {
            "protocol": "unknown",
            "protocol_error": "unexpected SMB2 command or negotiate structure size",
            "nt_status": f"0x{status:08x}",
        }
    if status != 0:
        return {
            "protocol": "SMB2",
            "protocol_error": "SMB2 negotiate returned a non-success NT status",
            "nt_status": f"0x{status:08x}",
        }
    security_mode = struct.unpack_from("<H", body, 2)[0]
    dialect = struct.unpack_from("<H", body, 4)[0]
    server_guid = body[8:24].hex()
    capabilities = struct.unpack_from("<I", body, 24)[0]
    max_transact, max_read, max_write = struct.unpack_from("<III", body, 28)
    filetime = struct.unpack_from("<Q", body, 40)[0]
    system_time = ""
    if filetime:
        try:
            system_time = dt.datetime.fromtimestamp(
                (filetime - 116444736000000000) / 10_000_000,
                tz=dt.timezone.utc,
            ).isoformat()
        except (OverflowError, OSError, ValueError):
            system_time = ""
    return {
        "protocol": "SMB2",
        "dialect": SMB2_DIALECTS.get(dialect, f"0x{dialect:04x}"),
        "dialect_hex": f"0x{dialect:04x}",
        "signing_enabled": bool(security_mode & 0x0001),
        "signing_required": bool(security_mode & 0x0002),
        "server_guid": server_guid,
        "capabilities": f"0x{capabilities:08x}",
        "max_transact_size": max_transact,
        "max_read_size": max_read,
        "max_write_size": max_write,
        "system_time": system_time,
    }


def _ldap_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return "base64:" + base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (list, tuple)):
        return [_ldap_value(item) for item in value[:64]]
    return bounded_text(value, 2048)


def _safe_ldap_attributes(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {}
    output: dict[str, Any] = {}
    for key in sorted(str(item) for item in raw)[:128]:
        casefolded = key.casefold()
        output[key] = (
            "[REDACTED]"
            if casefolded in LDAP_SENSITIVE_ATTRIBUTES
            else _ldap_value(raw.get(key))
        )
    return output


def _ldap_query_with_module(
    ldap3: Any,
    arguments: Mapping[str, Any],
    *,
    host: str,
    port: int,
    use_ssl: bool,
    timeout: float,
) -> Mapping[str, Any]:
    base_dn = bounded_text(arguments.get("base_dn"), 512)
    query = bounded_text(arguments.get("query"), LDAP_FILTER_LIMIT)
    if not base_dn or "\x00" in base_dn:
        raise CapabilityArgumentError("base_dn is required and must not contain NUL")
    if not query or "\x00" in query:
        raise CapabilityArgumentError("LDAP query filter is required")
    raw_attributes = arguments.get("attributes") or LDAP_DEFAULT_ATTRIBUTES
    if isinstance(raw_attributes, str) or not isinstance(raw_attributes, (list, tuple)):
        raise CapabilityArgumentError("attributes must be a list of LDAP attribute names")
    attributes: list[str] = []
    for item in list(raw_attributes)[:LDAP_ATTRIBUTE_LIMIT]:
        name = bounded_text(item, 64)
        if not LDAP_ATTRIBUTE_NAME.fullmatch(name):
            raise CapabilityArgumentError("LDAP attribute name is invalid")
        attributes.append(name)
    bind_dn = bounded_text(arguments.get("bind_dn"), 512)
    credential_env = bounded_text(arguments.get("credential_env"), 128)
    password = ""
    if bind_dn:
        if not LDAP_CREDENTIAL_ENV.fullmatch(credential_env):
            raise CapabilityArgumentError(
                "authenticated LDAP requires credential_env matching NETSEC_CRED_*"
            )
        password = os.environ.get(credential_env, "")
        if not password:
            raise CapabilityArgumentError(
                f"credential source is unavailable: {credential_env}"
            )
    elif credential_env:
        raise CapabilityArgumentError("credential_env requires bind_dn")
    limit = bounded_int(arguments, "size_limit", default=200, minimum=1, maximum=1000)
    scope_name = bounded_text(arguments.get("scope") or "subtree", 16).casefold()
    scope_value = {
        "base": getattr(ldap3, "BASE", "BASE"),
        "onelevel": getattr(ldap3, "LEVEL", "LEVEL"),
        "subtree": getattr(ldap3, "SUBTREE", "SUBTREE"),
    }.get(scope_name)
    if scope_value is None:
        raise CapabilityArgumentError("LDAP scope must be base, onelevel or subtree")
    tls_arguments: dict[str, Any] = {}
    if use_ssl and hasattr(ldap3, "Tls"):
        tls_arguments["tls"] = ldap3.Tls(validate=ssl.CERT_REQUIRED)
    server = ldap3.Server(
        host,
        port=port,
        use_ssl=use_ssl,
        get_info=getattr(ldap3, "NONE", None),
        connect_timeout=timeout,
        **tls_arguments,
    )
    connection = ldap3.Connection(
        server,
        user=bind_dn or None,
        password=password or None,
        auto_bind=False,
        receive_timeout=timeout,
        raise_exceptions=False,
    )
    if not connection.open():
        raise ConnectionError("LDAP connection could not be opened")
    try:
        if not connection.bind():
            result = dict(getattr(connection, "result", {}) or {})
            return {
                "kind": "ad_ldap_query",
                "status": "error",
                "summary": f"LDAP bind failed: {bounded_text(result.get('description'), 256)}",
                "payload": {
                    "host": host,
                    "port": port,
                    "bind_dn": bind_dn,
                    "ldap_result": {
                        "code": result.get("result"),
                        "description": bounded_text(result.get("description"), 256),
                    },
                    "entries": [],
                    "entry_count": 0,
                    "truncated": False,
                },
            }
        found = connection.search(
            search_base=base_dn,
            search_filter=query,
            search_scope=scope_value,
            attributes=attributes or getattr(ldap3, "ALL_ATTRIBUTES", "*"),
            size_limit=limit,
            time_limit=max(1, int(timeout)),
        )
        rows: list[dict[str, Any]] = []
        redacted_fields: set[str] = set()
        for response in list(getattr(connection, "response", ()) or ())[:limit]:
            if not isinstance(response, Mapping):
                continue
            if str(response.get("type") or "").casefold() != "searchresentry":
                continue
            raw = response.get("attributes")
            if isinstance(raw, Mapping):
                for key in raw:
                    if str(key).casefold() in LDAP_SENSITIVE_ATTRIBUTES:
                        redacted_fields.add(str(key))
            rows.append(
                {
                    "dn": bounded_text(response.get("dn"), 1024),
                    "attributes": _safe_ldap_attributes(raw),
                }
            )
        result = dict(getattr(connection, "result", {}) or {})
        result_code = result.get("result")
        truncated = len(rows) >= limit or result_code in {4, 11}
        status_name = "ok" if found or result_code in {0, 4, 11} else "error"
        return {
            "kind": "ad_ldap_query",
            "status": status_name,
            "summary": f"LDAP query returned {len(rows)} entr{'y' if len(rows) == 1 else 'ies'}",
            "payload": {
                "host": host,
                "port": port,
                "use_ssl": use_ssl,
                "base_dn": base_dn,
                "query": query,
                "scope": scope_name,
                "entries": rows,
                "entry_count": len(rows),
                "redacted_attributes": sorted(redacted_fields),
                "truncated": truncated,
                "ldap_result": {
                    "code": result_code,
                    "description": bounded_text(result.get("description"), 256),
                },
            },
        }
    finally:
        for method in ("unbind", "close"):
            callback = getattr(connection, method, None)
            if callable(callback):
                try:
                    callback()
                except Exception:  # noqa: BLE001 - cleanup must not hide the probe result
                    pass


def _winrm_target(value: Any) -> str:
    host, port, scheme = _host_port(
        value,
        default_port=5985,
        allow_scheme=True,
    )
    if not scheme:
        scheme = "https" if port == 5986 else "http"
    host_part = f"[{host}]" if ":" in host else host
    return urlunsplit((scheme, f"{host_part}:{port}", "/wsman", "", ""))


def _xml_local_name(element: Any) -> str:
    return str(getattr(element, "tag", "")).rsplit("}", 1)[-1].casefold()


def _winrm_identify(http: HttpAdapter, url: str, *, timeout: float) -> Mapping[str, Any]:
    response = http.request(
        "POST",
        url,
        headers={"Content-Type": "application/soap+xml;charset=UTF-8"},
        body=WINRM_IDENTIFY_BODY,
        timeout=timeout,
    )
    if response.body_truncated or len(response.body) > 1024 * 1024:
        raise CapabilityArgumentError("WinRM identify response exceeded the bounded size")
    values: dict[str, str] = {}
    if response.status == 200 and response.body.strip():
        try:
            root = ET.fromstring(response.body.decode("utf-8", errors="strict"))
        except (ET.ParseError, UnicodeDecodeError):
            root = None
        if root is not None:
            for element in root.iter():
                name = _xml_local_name(element)
                if name in {
                    "protocolversion",
                    "productvendor",
                    "productversion",
                    "manufacturer",
                }:
                    values[name] = bounded_text(element.text, 256)
    return {
        "kind": "ad_winrm_identify",
        "status": "ok" if response.status == 200 else "unknown",
        "target": url,
        "summary": (
            f"WinRM identify returned product {values.get('productversion') or 'unknown'}"
            if response.status == 200
            else f"WinRM identify returned HTTP {response.status}"
        ),
        "payload": {
            "url": url,
            "http_status": response.status,
            "protocol_version": values.get("protocolversion", ""),
            "product_vendor": values.get("productvendor", ""),
            "product_version": values.get("productversion", ""),
            "manufacturer": values.get("manufacturer", ""),
            "identified": bool(values),
        },
    }


def build_host_ad_protocol_pack(*, http_adapter: HttpAdapter | None = None) -> CapabilityPack:
    http = http_adapter or HttpAdapter()

    def ldap_query(arguments, task, provider):
        del task, provider
        host, port, _scheme = _host_port(
            arguments.get("target"),
            default_port=389,
            allow_scheme=False,
        )
        timeout = float(arguments.get("timeout") or 15)
        if timeout < 1 or timeout > 60:
            raise CapabilityArgumentError("timeout must be between 1 and 60 seconds")
        try:
            import ldap3
        except ImportError as exc:
            raise RuntimeError("ldap3 Python module is unavailable") from exc
        try:
            return _ldap_query_with_module(
                ldap3,
                arguments,
                host=host,
                port=port,
                use_ssl=port == 636,
                timeout=timeout,
            )
        except OSError:
            raise
        except Exception as exc:  # noqa: BLE001 - protocol transport errors are external
            if type(exc).__module__.startswith("ldap3"):
                raise ConnectionError(str(exc)) from exc
            raise

    def smb_negotiate(arguments, task, provider):
        del task, provider
        host, port, _scheme = _host_port(
            arguments.get("target"),
            default_port=445,
            allow_scheme=False,
        )
        timeout = float(arguments.get("timeout") or 10)
        if timeout < 0.5 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 0.5 and 30 seconds")
        inspected = dict(_smb2_negotiate_inspect(host, port, timeout=timeout))
        protocol_error = str(inspected.get("protocol_error") or "")
        return {
            "kind": "ad_smb_negotiate",
            "status": "unknown" if protocol_error else "ok",
            "target": f"{host}:{port}",
            "summary": (
                f"SMB negotiate error: {protocol_error}"
                if protocol_error
                else (
                    f"SMB negotiate: {inspected.get('dialect')} "
                    f"signing_required={inspected.get('signing_required')}"
                )
            ),
            "payload": {"host": host, "port": port, **inspected},
        }

    def kerberos_preflight(arguments, task, provider):
        del task, provider
        host, port, _scheme = _host_port(
            arguments.get("target"),
            default_port=88,
            allow_scheme=False,
        )
        realm = bounded_text(arguments.get("realm"), 253).upper()
        principal = bounded_text(arguments.get("principal"), 253)
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", realm):
            raise CapabilityArgumentError("realm must be a valid Kerberos realm")
        if "@" in principal:
            principal_name, principal_realm = principal.rsplit("@", 1)
            if principal_realm.upper() != realm:
                raise CapabilityArgumentError(
                    "principal realm does not match the target realm"
                )
        else:
            principal_name = principal
        if not principal_name or any(
            ord(char) < 32 or char.isspace() for char in principal_name
        ):
            raise CapabilityArgumentError(
                "principal must contain one non-empty component"
            )
        timeout = float(arguments.get("timeout") or 8)
        if timeout < 0.5 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 0.5 and 30 seconds")
        result = dict(
            _kerberos_preflight_probe(
                host,
                port,
                realm=realm,
                principal=principal_name,
                timeout=timeout,
            )
        )
        return {
            "kind": "ad_kerberos_preflight",
            "status": (
                "ok"
                if result.get("classification") != "protocol_error"
                else "unknown"
            ),
            "target": f"{host}:{port}",
            "summary": (
                f"Kerberos preflight for {principal_name}@{realm}: "
                f"{result.get('classification')}"
            ),
            "payload": {
                "host": host,
                "port": port,
                "realm": realm,
                "principal": principal_name,
                **result,
            },
        }

    def winrm_identify(arguments, task, provider):
        del task, provider
        url = _winrm_target(arguments.get("target"))
        timeout = float(arguments.get("timeout") or 10)
        if timeout < 0.5 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 0.5 and 30 seconds")
        return _winrm_identify(http, url, timeout=timeout)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="host-ad-protocols",
            domains=(
                "host",
                "active_directory",
                "ad",
                "ldap",
                "smb",
                "kerberos",
                "winrm",
                "protocol",
            ),
            description=(
                "Read-only live LDAP, SMB2, Kerberos preflight and WinRM identity "
                "protocol providers with bounded parsing and redaction."
            ),
            capabilities=(
                descriptor(
                    "ad.ldap.query",
                    ("host", "active_directory", "ad", "ldap"),
                    "Run a bounded read-only LDAP search against an authorized directory endpoint using ldap3, with credential references restricted to NETSEC_CRED_* environment sources and sensitive attributes redacted.",
                    scope_type="network",
                    metadata={"python_modules": ("ldap3",)},
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "base_dn": {"type": "string", "required": True},
                        "query": {"type": "string", "required": True},
                        "attributes": {"type": "array", "required": False},
                        "scope": {"type": "string", "required": False},
                        "bind_dn": {"type": "string", "required": False},
                        "credential_env": {"type": "string", "required": False},
                        "size_limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": 1000,
                        },
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 1,
                            "maximum": 60,
                        },
                    },
                ),
                descriptor(
                    "ad.smb.negotiate.inspect",
                    ("host", "active_directory", "ad", "smb", "protocol"),
                    "Send one unauthenticated SMB2 Negotiate request and project the selected dialect, signing policy, capabilities and size limits.",
                    scope_type="network",
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.5,
                            "maximum": 30,
                        },
                    },
                ),
                descriptor(
                    "ad.kerberos.preflight.inspect",
                    ("host", "active_directory", "ad", "kerberos", "protocol"),
                    "Probe one authorized principal with an unauthenticated AS-REQ and classify whether the KDC requires pre-authentication or accepts the request without it.",
                    scope_type="network",
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "realm": {"type": "string", "required": True},
                        "principal": {"type": "string", "required": True},
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.5,
                            "maximum": 30,
                        },
                    },
                ),
                descriptor(
                    "ad.winrm.identify",
                    ("host", "active_directory", "ad", "winrm", "protocol"),
                    "Send the standard unauthenticated WS-Management Identify request to an authorized WinRM endpoint and project product/protocol fields.",
                    scope_type="network",
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.5,
                            "maximum": 30,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "ad.ldap.query": {
                CapabilityProviderKind.PYTHON_RUNTIME: ldap_query,
            },
            "ad.smb.negotiate.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: smb_negotiate,
            },
            "ad.kerberos.preflight.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: kerberos_preflight,
            },
            "ad.winrm.identify": {
                CapabilityProviderKind.PYTHON_RUNTIME: winrm_identify,
            },
        },
    )


__all__ = ["build_host_ad_protocol_pack"]
