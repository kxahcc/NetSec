from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.execution_limits import remaining_timeout_seconds
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    workspace_path,
)
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_redaction import (
    redact_evidence_text,
    redact_evidence_value,
)


WEBSOCKET_FRAME_LIMIT = 1024 * 1024
WEBSOCKET_TOTAL_BYTES_LIMIT = 2 * 1024 * 1024
WEBSOCKET_TEXT_PREVIEW = 2048
WEBSOCKET_BINARY_INLINE_LIMIT = 64 * 1024
WEBSOCKET_SEND_MESSAGE_LIMIT = 32
WEBSOCKET_SEND_MESSAGE_BYTES = 64 * 1024
WEBSOCKET_SEND_TOTAL_BYTES = 512 * 1024
GRPC_HEALTH_RESPONSE_LIMIT = 16 * 1024
GRPC_DESCRIPTOR_LIMIT = 4 * 1024 * 1024
GRPC_RESPONSE_JSON_LIMIT = 256 * 1024
GRPC_SERVING_STATUS = {
    0: "UNKNOWN",
    1: "SERVING",
    2: "NOT_SERVING",
    3: "SERVICE_UNKNOWN",
}


def _capability(
    capability_id: str,
    domains: tuple[str, ...],
    description: str,
    *,
    input_schema: Mapping[str, Any],
    scope_type: str = "network",
    effect: EffectClass = EffectClass.READ_ONLY,
    risk: str = "low",
    metadata: Mapping[str, Any] | None = None,
    supports_cleanup: bool = False,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema),
        scope_type=scope_type,
        effect_class=effect,
        risk=risk,
        supports_cleanup=supports_cleanup,
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        metadata=dict(metadata or {}),
    )


def _websocket_target(value: Any) -> str:
    raw = bounded_text(value, 2048)
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise CapabilityArgumentError("WebSocket URL is invalid") from exc
    if parsed.scheme.casefold() not in {"ws", "wss"} or not parsed.hostname:
        raise CapabilityArgumentError("WebSocket URL must use ws:// or wss:// with a host")
    if parsed.username or parsed.password:
        raise CapabilityArgumentError("WebSocket URL must not contain credentials")
    if parsed.fragment:
        raise CapabilityArgumentError("WebSocket URL must not contain a fragment")
    host = parsed.hostname.casefold()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if parsed.scheme.casefold() == "wss" else 80
    netloc = host if port in {None, default_port} else f"{host}:{port}"
    return (
        f"{parsed.scheme.casefold()}://{netloc}{parsed.path or '/'}"
        + (f"?{parsed.query}" if parsed.query else "")
    )


def _grpc_target(value: Any) -> str:
    raw = bounded_text(value, 512).strip()
    if raw.startswith("grpc://"):
        raw = raw[len("grpc://") :]
    if not raw or any(char.isspace() for char in raw) or "/" in raw or "@" in raw:
        raise CapabilityArgumentError("gRPC target must be host:port")
    try:
        parsed = urlsplit("//" + raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise CapabilityArgumentError("gRPC target is invalid") from exc
    if not host or port is None or not 1 <= port <= 65535:
        raise CapabilityArgumentError("gRPC target requires a valid host and explicit port")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise CapabilityArgumentError("gRPC target must not include a path or query")
    return f"{host}:{port}"


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint value must be non-negative")
    chunks: list[int] = []
    while True:
        current = value & 0x7F
        value >>= 7
        if value:
            chunks.append(current | 0x80)
        else:
            chunks.append(current)
            break
    return bytes(chunks)


def _decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    result = 0
    shift = 0
    for index in range(offset, min(len(data), offset + 10)):
        byte = data[index]
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, index + 1
        shift += 7
    raise CapabilityArgumentError("gRPC health response contained an invalid varint")


def _grpc_health_request(service: str) -> bytes:
    encoded = service.encode("utf-8")
    if len(encoded) > 256:
        raise CapabilityArgumentError("gRPC health service name exceeds 256 bytes")
    if not encoded:
        return b""
    return b"\x0a" + _encode_varint(len(encoded)) + encoded


def _grpc_health_response_status(data: bytes) -> str:
    if len(data) > GRPC_HEALTH_RESPONSE_LIMIT:
        raise CapabilityArgumentError("gRPC health response exceeded the bounded size")
    offset = 0
    while offset < len(data):
        tag, offset = _decode_varint(data, offset)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            value, offset = _decode_varint(data, offset)
            if field_number == 1:
                return GRPC_SERVING_STATUS.get(value, f"STATUS_{value}")
        elif wire_type == 2:
            length, offset = _decode_varint(data, offset)
            if length < 0 or offset + length > len(data):
                raise CapabilityArgumentError("gRPC health response field is truncated")
            offset += length
        elif wire_type == 1:
            offset += 8
        elif wire_type == 5:
            offset += 4
        else:
            raise CapabilityArgumentError("gRPC health response contains an unsupported wire type")
        if offset > len(data):
            raise CapabilityArgumentError("gRPC health response is truncated")
    return "UNKNOWN"


def _websocket_messages(value: Any) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise CapabilityArgumentError("messages must be a list")
    if len(value) > WEBSOCKET_SEND_MESSAGE_LIMIT:
        raise CapabilityArgumentError(
            f"messages exceeds {WEBSOCKET_SEND_MESSAGE_LIMIT} items"
        )
    messages: list[str] = []
    total_bytes = 0
    for item in value:
        if isinstance(item, str):
            text = item
        elif isinstance(item, Mapping):
            try:
                text = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
            except (TypeError, ValueError) as exc:
                raise CapabilityArgumentError(
                    "WebSocket JSON message is not serializable"
                ) from exc
        else:
            raise CapabilityArgumentError(
                "each WebSocket message must be text or a JSON object"
            )
        encoded = text.encode("utf-8", errors="strict")
        if len(encoded) > WEBSOCKET_SEND_MESSAGE_BYTES:
            raise CapabilityArgumentError("WebSocket message exceeds the bounded size")
        total_bytes += len(encoded)
        if total_bytes > WEBSOCKET_SEND_TOTAL_BYTES:
            raise CapabilityArgumentError(
                "total WebSocket send payload exceeds the bounded size"
            )
        messages.append(text)
    if not messages:
        raise CapabilityArgumentError("messages must not be empty")
    return tuple(messages)


def _descriptor_pool(path: Path) -> Any:
    try:
        from google.protobuf import descriptor_pb2, descriptor_pool
    except ImportError as exc:
        raise RuntimeError("protobuf Python module is unavailable") from exc
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise CapabilityArgumentError("gRPC descriptor set could not be read") from exc
    if len(data) > GRPC_DESCRIPTOR_LIMIT:
        raise CapabilityArgumentError(
            f"gRPC descriptor set exceeds {GRPC_DESCRIPTOR_LIMIT} bytes"
        )
    descriptor_set = descriptor_pb2.FileDescriptorSet()
    try:
        descriptor_set.ParseFromString(data)
    except Exception as exc:  # noqa: BLE001 - protobuf parse errors are input errors
        raise CapabilityArgumentError("gRPC descriptor set is invalid") from exc
    if not descriptor_set.file:
        raise CapabilityArgumentError("gRPC descriptor set contains no files")
    pool = descriptor_pool.DescriptorPool()
    pending = list(descriptor_set.file)
    while pending:
        progressed = False
        next_pending = []
        for file_descriptor in pending:
            try:
                pool.AddSerializedFile(file_descriptor.SerializeToString())
                progressed = True
            except Exception:  # noqa: BLE001 - retry after dependencies are added
                next_pending.append(file_descriptor)
        if not progressed:
            raise CapabilityArgumentError("gRPC descriptor set has unresolved imports")
        pending = next_pending
    return pool


def _websocket_session(
    arguments: Mapping[str, Any],
    *,
    send_messages: tuple[str, ...] = (),
) -> dict[str, Any]:
    url = _websocket_target(arguments.get("url"))
    timeout = float(arguments.get("timeout") or 5)
    if timeout < 0.1 or timeout > 60:
        raise CapabilityArgumentError("timeout must be between 0.1 and 60 seconds")
    budget = min(timeout, remaining_timeout_seconds(timeout))
    close_reserve = min(0.25, max(0.001, budget * 0.1))
    deadline = time.monotonic() + max(0.001, budget - close_reserve)
    max_messages = bounded_int(
        arguments,
        "max_messages",
        default=8,
        minimum=1,
        maximum=64,
    )
    raw_subprotocols = arguments.get("subprotocols") or ()
    if isinstance(raw_subprotocols, str) or not isinstance(
        raw_subprotocols, (list, tuple)
    ):
        raise CapabilityArgumentError("subprotocols must be a list of strings")
    subprotocols = tuple(
        bounded_text(item, 128)
        for item in raw_subprotocols[:16]
        if bounded_text(item, 128)
    )
    origin = bounded_text(arguments.get("origin"), 512) or None
    try:
        from websockets.exceptions import ConnectionClosed
        from websockets.sync.client import connect
    except ImportError as exc:
        raise RuntimeError("websockets Python module is unavailable") from exc

    frames: list[dict[str, Any]] = []
    total_bytes = 0
    truncated = False
    timed_out = False
    close_code: int | None = None
    close_reason = ""
    subprotocol = ""
    sent_count = 0
    sent_bytes = 0
    connection = connect(
        url,
        open_timeout=max(0.001, deadline - time.monotonic()),
        close_timeout=close_reserve,
        max_size=WEBSOCKET_FRAME_LIMIT,
        subprotocols=subprotocols or None,
        origin=origin,
    )
    try:
        subprotocol = str(connection.subprotocol or "")
        for message in send_messages:
            try:
                connection.send(message)
            except ConnectionClosed as exc:
                raise ConnectionError(
                    "WebSocket closed before all messages were sent"
                ) from exc
            sent_count += 1
            sent_bytes += len(message.encode("utf-8"))
        for _index in range(max_messages):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                frame = connection.recv(timeout=remaining)
            except TimeoutError:
                timed_out = True
                break
            except ConnectionClosed:
                close_code = getattr(connection, "close_code", None)
                close_reason = redact_evidence_text(
                    getattr(connection, "close_reason", "") or "",
                    256,
                )
                break
            if isinstance(frame, str):
                encoded = frame.encode("utf-8", errors="replace")
                total_bytes += len(encoded)
                frames.append(
                    {
                        "type": "text",
                        "bytes": len(encoded),
                        "text": redact_evidence_text(frame, WEBSOCKET_TEXT_PREVIEW),
                        "truncated": len(frame) > WEBSOCKET_TEXT_PREVIEW,
                        "sha256": hashlib.sha256(encoded).hexdigest(),
                    }
                )
            else:
                binary = bytes(frame)
                total_bytes += len(binary)
                row: dict[str, Any] = {
                    "type": "binary",
                    "bytes": len(binary),
                    "sha256": hashlib.sha256(binary).hexdigest(),
                    "truncated": len(binary) > WEBSOCKET_BINARY_INLINE_LIMIT,
                }
                if len(binary) <= WEBSOCKET_BINARY_INLINE_LIMIT:
                    row["base64"] = base64.b64encode(binary).decode("ascii")
                frames.append(row)
            if total_bytes >= WEBSOCKET_TOTAL_BYTES_LIMIT:
                truncated = True
                break
        else:
            truncated = True
    finally:
        close_code = (
            close_code
            if close_code is not None
            else getattr(connection, "close_code", None)
        )
        close_reason = close_reason or redact_evidence_text(
            getattr(connection, "close_reason", "") or "",
            256,
        )
        try:
            connection.close(code=1000, reason="runtime capability complete")
        except Exception:  # noqa: BLE001 - closing a probe must not mask its result
            pass
    return {
        "url": url,
        "subprotocol": subprotocol,
        "sent_count": sent_count,
        "sent_bytes": sent_bytes,
        "frames": frames,
        "frame_count": len(frames),
        "total_bytes": total_bytes,
        "timed_out": timed_out,
        "truncated": truncated,
        "close_code": close_code,
        "close_reason": close_reason,
    }


def _grpc_channel(grpc_module: Any, target: str, *, tls: bool) -> Any:
    options = [
        ("grpc.max_receive_message_length", GRPC_RESPONSE_JSON_LIMIT),
        ("grpc.max_send_message_length", GRPC_DESCRIPTOR_LIMIT),
    ]
    if tls:
        return grpc_module.secure_channel(
            target,
            grpc_module.ssl_channel_credentials(),
            options=options,
        )
    return grpc_module.insecure_channel(target, options=options)


def build_api_transport_pack(*, workspace: Path) -> CapabilityPack:
    def websocket_receive(arguments, task, provider):
        del task, provider
        payload = _websocket_session(arguments)
        return {
            "kind": "api_websocket_transcript",
            "status": "ok",
            "target": payload["url"],
            "summary": (
                f"WebSocket connected and captured {payload['frame_count']} frame(s)"
                + (" before timeout" if payload["timed_out"] else "")
            ),
            "payload": payload,
        }

    def websocket_exchange(arguments, task, provider):
        del task, provider
        messages = _websocket_messages(arguments.get("messages"))
        payload = _websocket_session(arguments, send_messages=messages)
        return {
            "kind": "api_websocket_transcript",
            "status": "ok",
            "target": payload["url"],
            "summary": (
                f"WebSocket sent {payload['sent_count']} message(s) and captured "
                f"{payload['frame_count']} frame(s)"
            ),
            "payload": payload,
        }

    def grpc_health(arguments, task, provider):
        del task, provider
        target = _grpc_target(arguments.get("target"))
        service = bounded_text(arguments.get("service"), 256)
        timeout = float(arguments.get("timeout") or 5)
        if timeout < 0.1 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 0.1 and 30 seconds")
        use_tls = bool(arguments.get("tls", False))
        try:
            import grpc
        except ImportError as exc:
            raise RuntimeError("grpc Python module is unavailable") from exc
        channel = _grpc_channel(grpc, target, tls=use_tls)
        try:
            try:
                grpc.channel_ready_future(channel).result(timeout=timeout)
            except grpc.FutureTimeoutError as exc:
                raise TimeoutError(
                    "gRPC channel did not become ready before timeout"
                ) from exc
            method = channel.unary_unary(
                "/grpc.health.v1.Health/Check",
                request_serializer=lambda value: value,
                response_deserializer=lambda value: value,
            )
            try:
                response = method(_grpc_health_request(service), timeout=timeout)
            except grpc.RpcError as exc:
                code = (
                    exc.code().name
                    if callable(getattr(exc, "code", None))
                    else "UNKNOWN"
                )
                detail = redact_evidence_text(
                    str(getattr(exc, "details", lambda: "")() or ""),
                    512,
                )
                return {
                    "kind": "api_grpc_health",
                    "status": "unknown",
                    "target": target,
                    "summary": f"gRPC health RPC returned {code}",
                    "payload": {
                        "target": target,
                        "tls": use_tls,
                        "service": service,
                        "rpc_status": code,
                        "detail": detail,
                        "health_status": "UNKNOWN",
                    },
                }
            health_status = _grpc_health_response_status(bytes(response))
            return {
                "kind": "api_grpc_health",
                "status": "ok",
                "target": target,
                "summary": f"gRPC health for {service or 'server'}: {health_status}",
                "payload": {
                    "target": target,
                    "tls": use_tls,
                    "service": service,
                    "rpc_status": "OK",
                    "health_status": health_status,
                },
            }
        finally:
            channel.close()

    def grpc_invoke(arguments, task, provider):
        del task, provider
        target = _grpc_target(arguments.get("target"))
        timeout = float(arguments.get("timeout") or 10)
        if timeout < 0.1 or timeout > 60:
            raise CapabilityArgumentError("timeout must be between 0.1 and 60 seconds")
        use_tls = bool(arguments.get("tls", False))
        descriptor_path = workspace_path(workspace, arguments.get("descriptor_path"))
        if descriptor_path is None:
            raise CapabilityArgumentError("descriptor_path is required")
        method_name = bounded_text(arguments.get("method"), 512).strip().strip("/")
        parts = method_name.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise CapabilityArgumentError(
                "method must use package.Service/Method syntax"
            )
        request_payload = arguments.get("request")
        if not isinstance(request_payload, Mapping):
            raise CapabilityArgumentError("request must be a JSON object")
        try:
            request_json_size = len(
                json.dumps(
                    request_payload,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
            )
        except (TypeError, ValueError) as exc:
            raise CapabilityArgumentError("request JSON is not serializable") from exc
        if request_json_size > GRPC_RESPONSE_JSON_LIMIT:
            raise CapabilityArgumentError(
                "request JSON exceeds the bounded message size"
            )
        try:
            import grpc
            from google.protobuf import json_format, message_factory
        except ImportError as exc:
            raise RuntimeError(
                "grpc/protobuf Python modules are unavailable"
            ) from exc
        pool = _descriptor_pool(descriptor_path)
        try:
            service_descriptor = pool.FindServiceByName(parts[0])
            method_descriptor = service_descriptor.FindMethodByName(parts[1])
        except KeyError as exc:
            raise CapabilityArgumentError(
                "gRPC method is not declared in the descriptor set"
            ) from exc
        if method_descriptor.client_streaming or method_descriptor.server_streaming:
            raise CapabilityArgumentError(
                "streaming gRPC methods are not supported by this unary provider"
            )
        request_class = message_factory.GetMessageClass(method_descriptor.input_type)
        response_class = message_factory.GetMessageClass(method_descriptor.output_type)
        request_message = request_class()
        try:
            json_format.ParseDict(dict(request_payload), request_message)
        except Exception as exc:  # noqa: BLE001 - protobuf JSON errors are argument errors
            raise CapabilityArgumentError(
                f"gRPC request does not match the method schema: {exc}"
            ) from exc
        channel = _grpc_channel(grpc, target, tls=use_tls)
        rpc_path = f"/{service_descriptor.full_name}/{method_descriptor.name}"
        try:
            try:
                grpc.channel_ready_future(channel).result(timeout=timeout)
            except grpc.FutureTimeoutError as exc:
                raise TimeoutError(
                    "gRPC channel did not become ready before timeout"
                ) from exc
            call = channel.unary_unary(
                rpc_path,
                request_serializer=lambda value: value.SerializeToString(),
                response_deserializer=lambda value: response_class.FromString(value),
            )
            try:
                response = call(request_message, timeout=timeout)
            except grpc.RpcError as exc:
                code = (
                    exc.code().name
                    if callable(getattr(exc, "code", None))
                    else "UNKNOWN"
                )
                detail = redact_evidence_text(
                    str(getattr(exc, "details", lambda: "")() or ""),
                    512,
                )
                return {
                    "kind": "api_grpc_response",
                    "status": "unknown",
                    "target": target,
                    "summary": f"gRPC {method_name} returned {code}",
                    "payload": {
                        "target": target,
                        "method": method_name,
                        "tls": use_tls,
                        "rpc_status": code,
                        "detail": detail,
                        "response": {},
                        "response_truncated": False,
                    },
                }
            response_dict = json_format.MessageToDict(
                response,
                preserving_proto_field_name=True,
            )
            bounded = redact_evidence_value(
                response_dict,
                max_items=64,
                max_text=2048,
            )
            encoded = json.dumps(
                bounded,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            truncated = len(encoded) > GRPC_RESPONSE_JSON_LIMIT
            if truncated:
                bounded = {
                    "_truncated": True,
                    "byte_length": len(encoded),
                    "sha256": hashlib.sha256(encoded).hexdigest(),
                    "preview": encoded[:32_768].decode("utf-8", errors="ignore"),
                }
            return {
                "kind": "api_grpc_response",
                "status": "ok",
                "target": target,
                "summary": f"gRPC {method_name} returned OK",
                "payload": {
                    "target": target,
                    "method": method_name,
                    "tls": use_tls,
                    "rpc_status": "OK",
                    "response": bounded,
                    "response_truncated": truncated,
                },
            }
        finally:
            channel.close()

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="api-transports",
            domains=("api", "web", "transport", "websocket", "grpc"),
            description=(
                "Live API transport providers for WebSocket frame capture or "
                "approved exchange, gRPC Health/Check and descriptor-driven unary calls."
            ),
            capabilities=(
                _capability(
                    "api.websocket.receive",
                    ("api", "web", "transport", "websocket"),
                    "Open an authorized WebSocket URL, capture a bounded number of read-only server frames, and close the connection. This capability does not send application messages.",
                    metadata={"python_modules": ("websockets",)},
                    input_schema={
                        "url": {"type": "string", "required": True},
                        "subprotocols": {"type": "array", "required": False},
                        "origin": {"type": "string", "required": False},
                        "max_messages": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": 64,
                        },
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.1,
                            "maximum": 60,
                        },
                    },
                ),
                _capability(
                    "api.websocket.exchange",
                    ("api", "web", "transport", "websocket"),
                    "Send a bounded list of text/JSON messages on an authorized WebSocket and capture server replies. This is an external side effect and requires baseline, approval, compensating action and same-path readback.",
                    effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                    risk="medium",
                    supports_cleanup=True,
                    metadata={"python_modules": ("websockets",)},
                    input_schema={
                        "url": {"type": "string", "required": True},
                        "messages": {"type": "array", "required": True},
                        "subprotocols": {"type": "array", "required": False},
                        "origin": {"type": "string", "required": False},
                        "max_messages": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": 64,
                        },
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.1,
                            "maximum": 60,
                        },
                    },
                ),
                _capability(
                    "api.grpc.health",
                    ("api", "transport", "grpc", "health"),
                    "Call the standard read-only gRPC Health/Check RPC on an authorized host:port and report the serving status.",
                    metadata={"python_modules": ("grpc",)},
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "service": {"type": "string", "required": False},
                        "tls": {"type": "boolean", "required": False},
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.1,
                            "maximum": 30,
                        },
                    },
                ),
                _capability(
                    "api.grpc.invoke",
                    ("api", "transport", "grpc", "rpc"),
                    "Invoke a unary gRPC method declared by a descriptor set in the Run workspace, converting JSON request/response messages through protobuf. This is an external side effect and requires baseline, approval, compensating action and same-path readback.",
                    effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                    risk="medium",
                    supports_cleanup=True,
                    metadata={"python_modules": ("grpc", "google.protobuf")},
                    input_schema={
                        "target": {"type": "string", "required": True},
                        "descriptor_path": {"type": "string", "required": True},
                        "method": {"type": "string", "required": True},
                        "request": {"type": "object", "required": True},
                        "tls": {"type": "boolean", "required": False},
                        "timeout": {
                            "type": "number",
                            "required": False,
                            "minimum": 0.1,
                            "maximum": 60,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "api.websocket.receive": {
                CapabilityProviderKind.PYTHON_RUNTIME: websocket_receive,
            },
            "api.websocket.exchange": {
                CapabilityProviderKind.PYTHON_RUNTIME: websocket_exchange,
            },
            "api.grpc.health": {
                CapabilityProviderKind.PYTHON_RUNTIME: grpc_health,
            },
            "api.grpc.invoke": {
                CapabilityProviderKind.PYTHON_RUNTIME: grpc_invoke,
            },
        },
    )


__all__ = ["build_api_transport_pack"]
