from __future__ import annotations

import json
import re
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    descriptor,
    load_text_input,
    safe_url,
)
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_redaction import redact_evidence_text
from agent.kernel.execution_limits import raise_if_deadline_expired


CONTAINER_TEXT_LIMIT = 2 * 1024 * 1024
SERVICE_LIMIT = 500
PORT_LIMIT = 128
VOLUME_LIMIT = 128
ENVIRONMENT_LIMIT = 256
INSTRUCTION_LIMIT = 1000
STAGE_LIMIT = 128
REFERENCE_LIMIT = 128
_DANGEROUS_CAPABILITIES = {
    "ALL",
    "DAC_READ_SEARCH",
    "NET_ADMIN",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
}
_SENSITIVE_PATH_PREFIXES = (
    "/boot",
    "/etc",
    "/home",
    "/proc",
    "/root",
    "/run",
    "/sys",
    "/var/lib",
    "/var/run",
    "/dev",
)
_SENSITIVE_KEY_SUFFIXES = (
    "apikey",
    "auth",
    "credential",
    "credentials",
    "key",
    "passwd",
    "password",
    "privatekey",
    "secret",
    "token",
)


def _sensitive_key(name: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", bounded_text(name, 256).casefold())
    return normalized.endswith(_SENSITIVE_KEY_SUFFIXES) or normalized in {
        "awsaccesskeyid",
        "awssecretaccesskey",
        "databaseurl",
        "dburl",
    }


def _value_looks_sensitive(raw: Any) -> bool:
    value = bounded_text(raw, 2048)
    if re.search(r"://[^/\s:@]+:[^/\s@]+@", value):
        return True
    return bool(re.search(r"(?i)[?&](?:token|secret|password|key)=", value))


def _redact_command(raw: Any) -> str:
    return redact_evidence_text(raw, 512)


def _environment_rows(
    value: Any,
    *,
    label: str,
) -> tuple[list[dict[str, Any]], bool]:
    rows: list[dict[str, Any]] = []
    truncated = False
    if value is None:
        return rows, False
    if isinstance(value, Mapping):
        for index, (key, raw) in enumerate(value.items()):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if len(rows) >= ENVIRONMENT_LIMIT:
                truncated = True
                break
            text = bounded_text(raw, 2048)
            rows.append(
                {
                    "name": bounded_text(key, 256),
                    "sensitive": bool(_sensitive_key(key) or _value_looks_sensitive(text)),
                    "value_present": raw is not None,
                    "value_length": len(text),
                }
            )
        return rows, truncated
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for index, item in enumerate(value):
            if index % 256 == 0:
                raise_if_deadline_expired()
            if len(rows) >= ENVIRONMENT_LIMIT:
                truncated = True
                break
            text = bounded_text(item, 2048)
            name, separator, raw_value = text.partition("=")
            rows.append(
                {
                    "name": bounded_text(name, 256),
                    "sensitive": bool(
                        _sensitive_key(name)
                        or (separator and _value_looks_sensitive(raw_value))
                    ),
                    "value_present": bool(separator),
                    "value_length": len(raw_value) if separator else 0,
                }
            )
        return rows, truncated
    raise CapabilityArgumentError(f"{label} must be an object or array")


def _dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    instructions: list[tuple[str, str]] = []
    buffer = ""
    for raw in text.splitlines():
        raise_if_deadline_expired()
        line = raw.rstrip()
        if not buffer and (not line.strip() or line.lstrip().startswith("#")):
            continue
        continuation = line.endswith("\\")
        fragment = line[:-1] if continuation else line
        buffer = f"{buffer} {fragment.strip()}".strip() if buffer else fragment.strip()
        if continuation:
            continue
        if buffer:
            name, _, rest = buffer.partition(" ")
            instructions.append((name.upper(), rest.strip()))
            buffer = ""
    if buffer:
        name, _, rest = buffer.partition(" ")
        instructions.append((name.upper(), rest.strip()))
    return instructions


def _split_instruction(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def _expose_ports(value: str) -> tuple[list[dict[str, Any]], bool]:
    tokens = _split_instruction(value)
    ports: list[dict[str, Any]] = []
    for token in tokens[:PORT_LIMIT]:
        port_text, _, protocol = token.partition("/")
        ports.append(
            {
                "port": int(port_text) if port_text.isdigit() else bounded_text(port_text, 32),
                "protocol": (protocol or "tcp").casefold(),
            }
        )
    return ports, len(tokens) > PORT_LIMIT


def _image_parts(image: str) -> dict[str, Any]:
    clean = bounded_text(image, 512)
    last = clean.rsplit("/", 1)[-1]
    digest_pinned = "@sha256:" in clean
    tag = ""
    if not digest_pinned and ":" in last:
        tag = last.rsplit(":", 1)[1]
    return {
        "base_image": clean,
        "digest_pinned": digest_pinned,
        "image_tag": tag or ("digest" if digest_pinned else "latest"),
    }


def _copy_fields(value: str) -> dict[str, Any]:
    tokens = _split_instruction(value)
    flags: list[str] = []
    from_stage = ""
    while tokens and tokens[0].startswith("--"):
        flag = tokens.pop(0)
        if flag.startswith("--from="):
            from_stage = bounded_text(flag.split("=", 1)[1], 256)
        flags.append(flag.split("=", 1)[0])
    if value.strip().startswith("["):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                tokens = [str(item) for item in parsed]
        except ValueError:
            pass
    sources = [bounded_text(item, 512) for item in tokens[:-1]]
    destination = bounded_text(tokens[-1], 512) if tokens else ""
    return {
        "sources": sources[:64],
        "destination": destination,
        "from_stage": from_stage,
        "flags": sorted(set(flags)),
        "truncated": len(sources) > 64,
    }


def inspect_dockerfile(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=CONTAINER_TEXT_LIMIT,
        label="Dockerfile",
    )
    instructions = _dockerfile_instructions(text)
    stages: list[dict[str, Any]] = []
    global_args: list[dict[str, Any]] = []
    stage_names: set[str] = set()
    source_stage_count = 0
    overflow_stage = False
    truncated = False
    for name, rest in instructions:
        if name == "FROM":
            source_stage_count += 1
            if len(stages) >= STAGE_LIMIT:
                truncated = True
                overflow_stage = True
                continue
            overflow_stage = False
            tokens = _split_instruction(rest)
            platform = ""
            while tokens and tokens[0].startswith("--"):
                flag = tokens.pop(0)
                if flag.startswith("--platform="):
                    platform = bounded_text(flag.split("=", 1)[1], 128)
            if not tokens:
                raise CapabilityArgumentError("Dockerfile FROM requires an image")
            image = tokens[0]
            stage_name = tokens[2] if len(tokens) >= 3 and tokens[1].casefold() == "as" else ""
            from_stage = image.casefold() in stage_names
            stage = {
                "index": len(stages),
                "name": stage_name,
                "from_stage": from_stage,
                **_image_parts(image),
                "platform": platform,
                "user": "",
                "runs_as_root": None,
                "workdir": "",
                "environment": [],
                "arguments": [],
                "exposed_ports": [],
                "has_healthcheck": False,
                "instructions": [],
                "signals": [],
                "truncated": False,
            }
            stages.append(stage)
            if stage_name:
                stage_names.add(stage_name.casefold())
            if not from_stage and not stage["digest_pinned"] and stage["image_tag"] == "latest":
                stage["signals"].append("base_image_unpinned")
            continue
        if overflow_stage:
            continue
        if not stages:
            if name == "ARG":
                tokens = _split_instruction(rest)
                if len(global_args) + len(tokens) > ENVIRONMENT_LIMIT:
                    truncated = True
                for token in tokens[: max(0, ENVIRONMENT_LIMIT - len(global_args))]:
                    key, _, raw_value = token.partition("=")
                    global_args.append(
                        {
                            "name": bounded_text(key, 256),
                            "sensitive": _sensitive_key(key),
                            "value_present": bool(_) or "=" in token,
                            "value_length": len(raw_value) if "=" in token else 0,
                        }
                    )
                continue
            raise CapabilityArgumentError("Dockerfile instruction before FROM is invalid")
        stage = stages[-1]
        instruction: dict[str, Any] = {"instruction": name}
        if name in {"ARG", "ENV"}:
            tokens = _split_instruction(rest)
            if len(tokens) > ENVIRONMENT_LIMIT:
                stage["truncated"] = True
                truncated = True
                tokens = tokens[:ENVIRONMENT_LIMIT]
            rows: list[dict[str, Any]] = []
            if tokens and all("=" in token for token in tokens):
                for token in tokens:
                    key, _, raw_value = token.partition("=")
                    rows.append(
                        {
                            "name": bounded_text(key, 256),
                            "sensitive": _sensitive_key(key) or _value_looks_sensitive(raw_value),
                            "value_present": True,
                            "value_length": len(raw_value),
                        }
                    )
            elif tokens:
                key = tokens[0]
                raw_value = " ".join(tokens[1:])
                rows.append(
                    {
                        "name": bounded_text(key, 256),
                        "sensitive": _sensitive_key(key) or _value_looks_sensitive(raw_value),
                        "value_present": len(tokens) > 1,
                        "value_length": len(raw_value),
                    }
                )
            source_has_sensitive = any(row["sensitive"] for row in rows)
            target = stage["environment"] if name == "ENV" else stage["arguments"]
            remaining = max(0, ENVIRONMENT_LIMIT - len(target))
            if len(rows) > remaining:
                stage["truncated"] = True
                truncated = True
                rows = rows[:remaining]
            target.extend(rows)
            instruction["keys"] = [row["name"] for row in rows]
            if source_has_sensitive:
                stage["signals"].append("sensitive_environment_key")
        elif name == "USER":
            user = bounded_text(rest, 512)
            stage["user"] = user
            lowered = user.casefold()
            if lowered in {"", "root", "0"} or lowered.startswith(("root:", "0:")):
                stage["runs_as_root"] = True
                stage["signals"].append("runs_as_root")
            else:
                stage["runs_as_root"] = False
            instruction["user"] = user
        elif name == "WORKDIR":
            stage["workdir"] = bounded_text(rest, 512)
            instruction["path"] = stage["workdir"]
        elif name == "EXPOSE":
            ports, ports_truncated = _expose_ports(rest)
            if ports_truncated or len(stage["exposed_ports"]) + len(ports) > PORT_LIMIT:
                stage["truncated"] = True
                truncated = True
            stage["exposed_ports"].extend(ports)
            stage["exposed_ports"] = stage["exposed_ports"][:PORT_LIMIT]
            instruction["ports"] = ports
        elif name in {"COPY", "ADD"}:
            fields = _copy_fields(rest)
            if fields.get("truncated"):
                stage["truncated"] = True
                truncated = True
            if name == "ADD" and any(
                source.startswith(("http://", "https://")) for source in fields["sources"]
            ):
                stage["signals"].append("remote_add_source")
                fields["sources"] = [_safe_source(item) for item in fields["sources"]]
            instruction.update(fields)
        elif name == "RUN":
            redacted = _redact_command(rest)
            instruction["command_preview"] = redacted
            if re.search(r"\|\s*(?:ba|z|k)?sh\b", redacted, re.IGNORECASE):
                stage["signals"].append("manual_download_pipe")
            if re.search(r"https?://", redacted, re.IGNORECASE):
                stage["signals"].append("downloads_remote_content")
        elif name == "HEALTHCHECK":
            configured = bounded_text(rest, 64).casefold() != "none"
            stage["has_healthcheck"] = configured
            instruction["configured"] = configured
        elif name in {"CMD", "ENTRYPOINT", "SHELL"}:
            instruction["command_preview"] = _redact_command(rest)
        else:
            instruction["value_preview"] = _redact_command(rest)
        if len(stage["instructions"]) >= INSTRUCTION_LIMIT:
            stage["truncated"] = True
            truncated = True
        else:
            stage["instructions"].append(instruction)
    if not stages:
        raise CapabilityArgumentError("Dockerfile must contain at least one FROM stage")
    for stage in stages:
        stage["signals"] = sorted(set(stage["signals"]))
    return {
        "kind": "container_dockerfile",
        "status": "ok",
        "summary": f"Dockerfile contains {len(stages)} stage(s)",
        "payload": {
            "source": source,
            "format": "dockerfile",
            "source_stage_count": source_stage_count,
            "stage_count": len(stages),
            "global_args": global_args[:256],
            "stages": stages,
            "limits": {
                "text_bytes": CONTAINER_TEXT_LIMIT,
                "stages": STAGE_LIMIT,
                "instructions_per_stage": INSTRUCTION_LIMIT,
                "environment_per_stage": ENVIRONMENT_LIMIT,
            },
            "truncated": bool(truncated or any(stage["truncated"] for stage in stages)),
        },
    }


def _safe_source(value: str) -> str:
    text = bounded_text(value, 512)
    if text.startswith(("http://", "https://")):
        return safe_url(text)
    return text


def _port_value(value: Any) -> int | str:
    text = bounded_text(value, 32)
    return int(text) if text.isdigit() else text


def _compose_port(entry: Any) -> dict[str, Any] | None:
    if isinstance(entry, Mapping):
        target = entry.get("target")
        if target is None:
            return None
        return {
            "port": _port_value(target),
            "published": _port_value(entry.get("published"))
            if entry.get("published") is not None
            else None,
            "host_ip": bounded_text(entry.get("host_ip"), 128),
            "protocol": bounded_text(entry.get("protocol") or "tcp", 16).casefold(),
            "mode": bounded_text(entry.get("mode") or "ingress", 32),
        }
    if not isinstance(entry, (str, int)):
        return None
    text = bounded_text(entry, 512)
    protocol = "tcp"
    if "/" in text:
        text, protocol = text.rsplit("/", 1)
    target = published = host_ip = ""
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            host_ip = text[1:end]
            text = text[end + 1 :].lstrip(":")
    parts = text.split(":") if text else []
    if len(parts) == 1:
        target = parts[0]
    elif len(parts) == 2:
        published, target = parts
    elif len(parts) >= 3:
        if not host_ip:
            host_ip = ":".join(parts[:-2])
        published, target = parts[-2], parts[-1]
    if not target:
        return None
    return {
        "port": _port_value(target),
        "published": _port_value(published) if published else None,
        "host_ip": host_ip,
        "protocol": protocol.casefold() or "tcp",
        "mode": "ingress",
    }


def _host_path_sensitive(source: str) -> bool:
    if not source.startswith("/"):
        return False
    normalized = source.rstrip("/") or "/"
    return normalized in _SENSITIVE_PATH_PREFIXES or any(
        normalized.startswith(prefix + "/") for prefix in _SENSITIVE_PATH_PREFIXES
    )


def _compose_volume(entry: Any) -> dict[str, Any] | None:
    if isinstance(entry, Mapping):
        volume_type = bounded_text(entry.get("type") or "volume", 32).casefold()
        source = bounded_text(entry.get("source"), 512)
        target = bounded_text(entry.get("target"), 512)
        read_only = bool(entry.get("read_only"))
        mode = ""
    elif isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) == 1:
            volume_type, source, target, mode = "anonymous", "", parts[0], ""
        else:
            source, target = parts[0], parts[1]
            mode = parts[2] if len(parts) >= 3 else ""
            volume_type = "bind" if source.startswith(("/", ".", "~")) else "volume"
            read_only = "ro" in mode.split(",")
    else:
        return None
    if not target:
        return None
    docker_socket = source in {"/var/run/docker.sock", "/run/docker.sock"}
    sensitive = _host_path_sensitive(source) and not docker_socket
    return {
        "type": volume_type,
        "source": source,
        "target": target,
        "read_only": bool(read_only),
        "docker_socket_mount": docker_socket,
        "host_sensitive_path": sensitive,
        "mode": bounded_text(mode, 64),
    }


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [bounded_text(value, 512)]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [
            bounded_text(item, 512)
            for item in value[:128]
            if isinstance(item, (str, int, float))
        ]
    return []


def _named_entries(value: Any) -> list[str]:
    if isinstance(value, Mapping):
        return [bounded_text(key, 256) for key in list(value)[:128]]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        names: list[str] = []
        for item in value[:128]:
            if isinstance(item, str):
                names.append(bounded_text(item, 256))
            elif isinstance(item, Mapping):
                names.append(
                    bounded_text(
                        item.get("source") or item.get("target"),
                        256,
                    )
                )
        return [item for item in names if item]
    return []


def _collection_truncated(value: Any, limit: int = REFERENCE_LIMIT) -> bool:
    if isinstance(value, Mapping):
        return len(value) > limit
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return len(value) > limit
    return False


def _compose_build(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        context = bounded_text(value.get("context"), 512)
        dockerfile = bounded_text(value.get("dockerfile") or "Dockerfile", 256)
        if context.startswith(("http://", "https://", "git@")):
            context = safe_url(context)
        return {"context": context, "dockerfile": dockerfile}
    if isinstance(value, str):
        context = safe_url(value) if value.startswith(("http://", "https://", "git@")) else bounded_text(value, 512)
        return {"context": context, "dockerfile": "Dockerfile"}
    return {}


def _compose_services(
    payload: Mapping[str, Any],
    *,
    limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    raw_services = payload.get("services")
    if not isinstance(raw_services, Mapping) or not raw_services:
        raise CapabilityArgumentError("Compose file requires a non-empty services object")
    services: list[dict[str, Any]] = []
    truncated = False
    for index, (name, raw) in enumerate(raw_services.items()):
        if index % 32 == 0:
            raise_if_deadline_expired()
        if len(services) >= limit:
            truncated = True
            break
        if not isinstance(raw, Mapping):
            raise CapabilityArgumentError(f"service {name} must be an object")
        image = bounded_text(raw.get("image"), 512)
        image_info = _image_parts(image) if image else {}
        environment, environment_truncated = _environment_rows(
            raw.get("environment"), label=f"service {name} environment"
        )
        ports_value = raw.get("ports")
        if ports_value is not None and (
            not isinstance(ports_value, Sequence)
            or isinstance(ports_value, (str, bytes, bytearray))
        ):
            raise CapabilityArgumentError(f"service {name} ports must be an array")
        port_entries = ports_value or []
        ports: list[dict[str, Any]] = []
        if isinstance(port_entries, Sequence) and not isinstance(port_entries, (str, bytes)):
            for port_entry in list(port_entries)[:PORT_LIMIT]:
                parsed = _compose_port(port_entry)
                if parsed:
                    ports.append(parsed)
        raw_volumes = raw.get("volumes")
        if raw_volumes is not None and (
            not isinstance(raw_volumes, Sequence)
            or isinstance(raw_volumes, (str, bytes, bytearray))
        ):
            raise CapabilityArgumentError(f"service {name} volumes must be an array")
        volumes: list[dict[str, Any]] = []
        if isinstance(raw_volumes, Sequence) and not isinstance(raw_volumes, (str, bytes)):
            for volume_entry in list(raw_volumes)[:VOLUME_LIMIT]:
                parsed = _compose_volume(volume_entry)
                if parsed:
                    volumes.append(parsed)
        service_truncated = bool(
            environment_truncated
            or len(port_entries) > PORT_LIMIT
            or isinstance(raw_volumes, Sequence)
            and not isinstance(raw_volumes, (str, bytes, bytearray))
            and len(raw_volumes) > VOLUME_LIMIT
        )
        cap_add = sorted({item.upper() for item in _string_list(raw.get("cap_add"))})
        cap_drop = sorted({item.upper() for item in _string_list(raw.get("cap_drop"))})
        user = bounded_text(raw.get("user"), 512)
        lowered_user = user.casefold()
        root_user = bool(
            lowered_user in {"root", "0"}
            or lowered_user.startswith(("root:", "0:"))
        )
        runs_as_root: bool | None = True if root_user else False if user else None
        network_mode = bounded_text(raw.get("network_mode"), 128)
        pid = bounded_text(raw.get("pid"), 128)
        ipc = bounded_text(raw.get("ipc"), 128)
        privileged = bool(raw.get("privileged"))
        read_only = bool(raw.get("read_only"))
        docker_socket_mount = any(item["docker_socket_mount"] for item in volumes)
        sensitive_mounts = [item["source"] for item in volumes if item["host_sensitive_path"]]
        dangerous_caps = sorted(set(cap_add) & _DANGEROUS_CAPABILITIES)
        devices = _string_list(raw.get("devices"))
        signals: list[str] = []
        if privileged:
            signals.append("privileged")
        if network_mode.casefold() == "host":
            signals.append("host_network")
        if pid.casefold() == "host":
            signals.append("host_pid")
        if ipc.casefold() == "host":
            signals.append("host_ipc")
        if root_user:
            signals.append("root_user")
        if not read_only:
            signals.append("root_filesystem_not_read_only")
        if docker_socket_mount:
            signals.append("docker_socket_mount")
        if sensitive_mounts:
            signals.append("host_sensitive_mount")
        if dangerous_caps:
            signals.append("dangerous_capability_added")
        if any(item["sensitive"] for item in environment):
            signals.append("sensitive_environment_key")
        if image and not image_info["digest_pinned"] and image_info["image_tag"] == "latest":
            signals.append("base_image_unpinned")
        if devices:
            signals.append("host_device_mount")
        for reference_value in (
            raw.get("env_file"),
            raw.get("cap_add"),
            raw.get("cap_drop"),
            raw.get("security_opt"),
            raw.get("devices"),
            raw.get("networks"),
            raw.get("depends_on"),
            raw.get("secrets"),
            raw.get("configs"),
            raw.get("profiles"),
        ):
            if _collection_truncated(reference_value):
                service_truncated = True
        healthcheck = raw.get("healthcheck")
        has_healthcheck = isinstance(healthcheck, Mapping) and not bool(healthcheck.get("disable"))
        services.append(
            {
                "name": bounded_text(name, 256),
                "image": image,
                **({"image_digest_pinned": image_info["digest_pinned"], "image_tag": image_info["image_tag"]} if image_info else {}),
                "build": _compose_build(raw.get("build")),
                "privileged": privileged,
                "network_mode": network_mode,
                "pid": pid,
                "ipc": ipc,
                "user": user,
                "runs_as_root": runs_as_root,
                "read_only": read_only,
                "ports": ports,
                "volumes": volumes,
                "environment": environment,
                "env_file": _string_list(raw.get("env_file")),
                "cap_add": cap_add,
                "cap_drop": cap_drop,
                "security_opt": _string_list(raw.get("security_opt")),
                "devices": devices,
                "docker_socket_mount": docker_socket_mount,
                "host_sensitive_mounts": sensitive_mounts,
                "has_healthcheck": has_healthcheck,
                "networks": _named_entries(raw.get("networks")),
                "depends_on": _named_entries(raw.get("depends_on")),
                "secrets": _named_entries(raw.get("secrets")),
                "configs": _named_entries(raw.get("configs")),
                "profiles": _string_list(raw.get("profiles")),
                "signals": sorted(set(signals)),
                "truncated": service_truncated,
            }
        )
        truncated = truncated or service_truncated
    return services, truncated


def inspect_compose(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    text, source = load_text_input(
        arguments,
        workspace,
        max_bytes=CONTAINER_TEXT_LIMIT,
        label="Docker Compose file",
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=100,
        minimum=1,
        maximum=SERVICE_LIMIT,
    )
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CapabilityArgumentError("Docker Compose input must be valid YAML") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError("Docker Compose root must be an object")
    services, truncated = _compose_services(payload, limit=limit)
    networks = _named_entries(payload.get("networks"))
    volumes = _named_entries(payload.get("volumes"))
    secrets = _named_entries(payload.get("secrets"))
    configs = _named_entries(payload.get("configs"))
    truncated = bool(
        truncated
        or _collection_truncated(payload.get("networks"))
        or _collection_truncated(payload.get("volumes"))
        or _collection_truncated(payload.get("secrets"))
        or _collection_truncated(payload.get("configs"))
    )
    return {
        "kind": "container_compose",
        "status": "ok",
        "summary": f"Docker Compose file defines {len(services)} service(s)",
        "payload": {
            "source": source,
            "format": "compose-yaml",
            "version": bounded_text(payload.get("version"), 64),
            "name": bounded_text(payload.get("name"), 256),
            "service_count": len(services),
            "services": services,
            "networks": networks,
            "volumes": volumes,
            "secrets": secrets,
            "configs": configs,
            "limits": {"services": limit, "ports_per_service": PORT_LIMIT, "volumes_per_service": VOLUME_LIMIT},
            "truncated": bool(truncated),
        },
    }


def build_container_config_pack(workspace: Path) -> CapabilityPack:
    def dockerfile_handler(arguments, task, provider):
        del task, provider
        return inspect_dockerfile(arguments, workspace)

    def compose_handler(arguments, task, provider):
        del task, provider
        return inspect_compose(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="container-config",
            domains=("cloud", "adversarial", "container", "iac"),
            description="Dockerfile and Docker Compose security metadata inspection.",
            capabilities=(
                descriptor(
                    "container.dockerfile.inspect",
                    ("cloud", "adversarial", "container", "iac"),
                    "Parse Dockerfile stages, base-image pinning, users, ports, secret-like keys, copy/add sources and security-relevant signals.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                    },
                ),
                descriptor(
                    "container.compose.inspect",
                    ("cloud", "adversarial", "container", "iac"),
                    "Inspect Docker Compose services, privilege, namespaces, ports, mounts, capabilities and environment key sensitivity without exposing values.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": SERVICE_LIMIT},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "container.dockerfile.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: dockerfile_handler,
            },
            "container.compose.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: compose_handler,
            },
        },
    )
