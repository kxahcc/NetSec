from __future__ import annotations

import base64
import hashlib
import os
import re
import struct
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_text,
    descriptor,
    workspace_path,
)
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


HOST_FILE_LIMIT = 1024 * 1024
HOST_SCAN_FILE_LIMIT = 5000
AUTHORIZED_KEY_LIMIT = 1000
PASSWD_LIMIT = 2000
SUDOERS_INCLUDE_LIMIT = 128
SUDOERS_ALIAS_MEMBER_LIMIT = 128
SUDOERS_RULE_COMMAND_LIMIT = 128
_IGNORED_DIRECTORIES = {".git", ".hg", "node_modules", "__pycache__", ".venv", "venv"}
_KEY_TYPE = r"(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
_KEY_LINE = re.compile(
    rf"(?:(?P<options>.+?)\s+)?(?P<type>{_KEY_TYPE})\s+(?P<blob>[A-Za-z0-9+/=]+)(?:\s+(?P<comment>.*))?$"
)
_SUDO_TAG = re.compile(
    r"\b(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|MAIL|NOMAIL)\s*:",
    re.IGNORECASE,
)
_SSH_SIGNAL_RULES = {
    ("permitrootlogin", "yes"): "root_login_enabled",
    ("passwordauthentication", "yes"): "password_authentication_enabled",
    ("permitemptypasswords", "yes"): "empty_passwords_allowed",
    ("x11forwarding", "yes"): "x11_forwarding_enabled",
    ("gatewayports", "yes"): "gateway_ports_enabled",
    ("permittunnel", "yes"): "tunnel_allowed",
}


def _classify_file(relative: str) -> str:
    parts = Path(relative).parts
    name = parts[-1].casefold() if parts else ""
    parent = parts[-2].casefold() if len(parts) >= 2 else ""
    if name == "sshd_config":
        return "sshd"
    if name == "sudoers" or parent == "sudoers.d":
        return "sudoers"
    if name == "authorized_keys" and parent == ".ssh":
        return "authorized_keys"
    if name == "passwd":
        return "passwd"
    if name == "shadow":
        return "shadow"
    return ""


def _read_text(path: Path) -> tuple[str, str]:
    try:
        if path.stat().st_size > HOST_FILE_LIMIT:
            return "", f"file exceeds {HOST_FILE_LIMIT} bytes"
        with path.open("rb") as handle:
            data = handle.read(HOST_FILE_LIMIT + 1)
    except OSError as exc:
        return "", f"read error: {type(exc).__name__}"
    if len(data) > HOST_FILE_LIMIT:
        return "", f"file exceeds {HOST_FILE_LIMIT} bytes"
    return data.decode("utf-8", "replace"), ""


def _collect_files(root: Path, workspace: Path) -> tuple[dict[str, list[Path]], bool]:
    classified: dict[str, list[Path]] = {
        "sshd": [],
        "sudoers": [],
        "authorized_keys": [],
        "passwd": [],
        "shadow": [],
    }
    truncated = False
    seen = 0
    if root.is_file():
        relative = root.relative_to(workspace.resolve()).as_posix()
        kind = _classify_file(relative)
        if kind:
            classified[kind].append(root)
        return classified, False
    for current, directories, names in os.walk(root):
        raise_if_deadline_expired()
        directories[:] = sorted(
            directory for directory in directories if directory not in _IGNORED_DIRECTORIES
        )
        for name in sorted(names):
            raise_if_deadline_expired()
            path = Path(current) / name
            try:
                path.resolve().relative_to(workspace.resolve())
            except (OSError, ValueError):
                continue
            seen += 1
            if seen > HOST_SCAN_FILE_LIMIT:
                truncated = True
                break
            relative = path.relative_to(workspace.resolve()).as_posix()
            kind = _classify_file(relative)
            if kind:
                classified[kind].append(path)
        if truncated:
            break
    return classified, truncated


def _read_uint32_blob(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        return b"", len(blob)
    length = struct.unpack_from(">I", blob, offset)[0]
    start = offset + 4
    end = start + length
    if end > len(blob):
        return b"", len(blob)
    return blob[start:end], end


def _ssh_key_bits(key_type: str, blob: str) -> int | None:
    try:
        decoded = base64.b64decode(blob, validate=True)
        first, offset = _read_uint32_blob(decoded, 0)
        if first.decode("ascii", "replace") != key_type:
            return None
        if key_type == "ssh-rsa":
            _exponent, offset = _read_uint32_blob(decoded, offset)
            modulus, offset = _read_uint32_blob(decoded, offset)
            return int.from_bytes(modulus, "big").bit_length()
        if key_type == "ssh-ed25519":
            material, offset = _read_uint32_blob(decoded, offset)
            return len(material) * 8
        if key_type.startswith("ecdsa-sha2-nistp"):
            _curve, offset = _read_uint32_blob(decoded, offset)
            _point, offset = _read_uint32_blob(decoded, offset)
            return int(key_type.rsplit("nistp", 1)[1])
        return None
    except (ValueError, struct.error, UnicodeDecodeError):
        return None


def _fingerprint(blob: str) -> str:
    try:
        decoded = base64.b64decode(blob, validate=True)
    except ValueError:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(decoded).digest()).decode("ascii").rstrip("=")


def _option_names(options: str) -> list[str]:
    names: list[str] = []
    current: list[str] = []
    quoted = False
    escaped = False
    for character in options:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
            current.append(character)
        elif character == "," and not quoted:
            names.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    if current:
        names.append("".join(current).strip())
    return [item.split("=", 1)[0].strip().casefold() for item in names if item]


def _parse_authorized_keys(text: str, path: str) -> dict[str, Any]:
    keys: list[dict[str, Any]] = []
    errors = 0
    truncated = False
    restrictive = {
        "command", "from", "no-agent-forwarding", "no-port-forwarding", "no-pty",
        "no-user-rc", "no-x11-forwarding", "permitopen", "permitlisten", "principals",
        "restrict", "tunnel",
    }
    for index, raw in enumerate(text.splitlines()):
        if index % 256 == 0:
            raise_if_deadline_expired()
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _KEY_LINE.search(line)
        if match is None:
            errors += 1
            continue
        if len(keys) >= AUTHORIZED_KEY_LIMIT:
            truncated = True
            break
        option_names = _option_names(match.group("options") or "")
        key_type = match.group("type")
        blob = match.group("blob")
        keys.append(
            {
                "key_type": key_type,
                "bits": _ssh_key_bits(key_type, blob),
                "fingerprint": _fingerprint(blob),
                "comment": bounded_text(match.group("comment") or "", 256),
                "options": sorted(set(option_names)),
                "restricted": bool(set(option_names) & restrictive),
                "forced_command": "command" in option_names,
                "source_restriction": "from" in option_names,
            }
        )
    return {"path": path, "key_count": len(keys), "keys": keys, "parse_errors": errors, "truncated": truncated}


def _parse_passwd(text: str, path: str) -> dict[str, Any]:
    accounts: list[dict[str, Any]] = []
    signals: list[str] = []
    errors = 0
    truncated = False
    for index, raw in enumerate(text.splitlines()):
        if index % 256 == 0:
            raise_if_deadline_expired()
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            errors += 1
            continue
        if len(accounts) >= PASSWD_LIMIT:
            truncated = True
            break
        name, password_field, uid_text, gid_text, gecos, home, shell = fields
        try:
            uid, gid = int(uid_text), int(gid_text)
        except ValueError:
            errors += 1
            continue
        marker = (
            "shadow" if password_field == "x" else "locked"
            if password_field in {"!", "*"} or password_field.startswith(("!", "*"))
            else "empty" if password_field == "" else "inline_hash"
        )
        if uid == 0 and name != "root":
            signals.append("uid0_non_root")
        if shell in {"/bin/false", "/usr/sbin/nologin", "/sbin/nologin"}:
            signals.append("nologin_account")
        if marker == "empty":
            signals.append("empty_password_marker")
        accounts.append(
            {
                "name": bounded_text(name, 256),
                "uid": uid,
                "gid": gid,
                "gecos": bounded_text(gecos, 256),
                "home": bounded_text(home, 512),
                "shell": bounded_text(shell, 256),
                "password_marker": marker,
            }
        )
    return {"path": path, "account_count": len(accounts), "accounts": accounts, "signals": sorted(set(signals)), "parse_errors": errors, "truncated": truncated}


def _hash_algorithm(value: str) -> str:
    if not value:
        return "empty"
    if value.startswith(("!", "*")):
        return "locked"
    if value.startswith("$1$"):
        return "md5crypt"
    if value.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if value.startswith("$5$"):
        return "sha256crypt"
    if value.startswith("$6$"):
        return "sha512crypt"
    if value.startswith("$y$"):
        return "yescrypt"
    if value.startswith("$7$"):
        return "scrypt"
    return "unknown"


def _parse_shadow(text: str, path: str) -> dict[str, Any]:
    accounts: list[dict[str, Any]] = []
    signals: list[str] = []
    errors = 0
    truncated = False
    for index, raw in enumerate(text.splitlines()):
        if index % 256 == 0:
            raise_if_deadline_expired()
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 2:
            errors += 1
            continue
        if len(accounts) >= PASSWD_LIMIT:
            truncated = True
            break
        name, hash_field = fields[0], fields[1]
        algorithm = _hash_algorithm(hash_field)
        if algorithm == "empty":
            signals.append("empty_password")
        if algorithm == "locked":
            signals.append("locked_password")
        accounts.append(
            {
                "name": bounded_text(name, 256),
                "hash_algorithm": algorithm,
                "hash_length": len(hash_field),
                "account_expire_days": bounded_text(fields[7], 32) if len(fields) > 7 else "",
                "password_inactive_days": bounded_text(fields[6], 32) if len(fields) > 6 else "",
            }
        )
    return {"path": path, "account_count": len(accounts), "accounts": accounts, "signals": sorted(set(signals)), "parse_errors": errors, "truncated": truncated}


def _parse_sshd(text: str, path: str) -> dict[str, Any]:
    directives: list[dict[str, str]] = []
    first_global: dict[str, str] = {}
    signals: set[str] = set()
    context = "global"
    errors = 0
    truncated = False
    for index, raw in enumerate(text.splitlines()):
        if index % 512 == 0:
            raise_if_deadline_expired()
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors += 1
            continue
        keyword = parts[0].casefold()
        value = bounded_text(parts[1], 512)
        if keyword == "match":
            context = f"match:{value}"
            if len(directives) < 2000:
                directives.append({"context": "global", "keyword": "match", "value": value})
            else:
                truncated = True
            continue
        if len(directives) >= 2000:
            truncated = True
            continue
        directives.append({"context": context, "keyword": keyword, "value": value})
        if context != "global":
            continue
        first_global.setdefault(keyword, value)
        normalized = value.strip().casefold()
        signal = _SSH_SIGNAL_RULES.get((keyword, normalized))
        if signal:
            signals.add(signal)
        if keyword == "passwordauthentication" and normalized == "no":
            signals.add("password_authentication_disabled")
        if keyword == "permitrootlogin":
            if normalized == "no":
                signals.add("root_login_disabled")
            elif normalized in {"prohibit-password", "without-password"}:
                signals.add("root_login_key_only")
        if keyword == "permitemptypasswords" and normalized == "no":
            signals.add("empty_passwords_disabled")
    max_auth_tries: int | None = None
    if "maxauthtries" in first_global:
        try:
            max_auth_tries = int(first_global["maxauthtries"])
        except ValueError:
            max_auth_tries = None
        if max_auth_tries is not None and max_auth_tries > 3:
            signals.add("high_max_auth_tries")
    return {
        "path": path,
        "directive_count": len(directives),
        "directives": directives,
        "global_first_values": first_global,
        "max_auth_tries": max_auth_tries,
        "signals": sorted(signals),
        "parse_errors": errors,
        "truncated": truncated,
    }


def _parse_sudoers(text: str, path: str) -> dict[str, Any]:
    includes: list[str] = []
    aliases: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    errors = 0
    truncated = False
    for index, raw in enumerate(text.splitlines()):
        if index % 256 == 0:
            raise_if_deadline_expired()
        line = raw.strip()
        if not line:
            continue
        lower = line.casefold()
        if lower.startswith(("#include", "@include")):
            directive, _, target = line.partition(" ")
            if len(includes) < SUDOERS_INCLUDE_LIMIT:
                includes.append(f"{directive.strip()} {bounded_text(target, 512)}".strip())
            else:
                truncated = True
            continue
        if line.startswith("#") and not re.match(r"^#\d+\s", line):
            continue
        alias_match = re.match(r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\s+(.+?)\s*=\s*(.+)$", line, re.IGNORECASE)
        if alias_match:
            if len(aliases) >= 512:
                truncated = True
                continue
            members = alias_match.group(3).split(",")
            if len(members) > SUDOERS_ALIAS_MEMBER_LIMIT:
                truncated = True
            aliases.append(
                {
                    "kind": alias_match.group(1).casefold(),
                    "name": bounded_text(alias_match.group(2), 256),
                    "members": [
                        bounded_text(item, 256)
                        for item in members[:SUDOERS_ALIAS_MEMBER_LIMIT]
                    ],
                }
            )
            continue
        if lower.startswith("defaults"):
            continue
        if "=" not in line:
            errors += 1
            continue
        if len(rules) >= 1000:
            truncated = True
            continue
        left, right = line.split("=", 1)
        left_tokens = left.split()
        if len(left_tokens) < 2:
            errors += 1
            continue
        principal = " ".join(left_tokens[:-1])
        host = left_tokens[-1]
        right = right.strip()
        runas = ""
        runas_match = re.match(r"^\(([^)]*)\)\s*(.*)$", right)
        if runas_match:
            runas = bounded_text(runas_match.group(1), 256)
            right = runas_match.group(2)
        tags = sorted({tag.upper() for tag in _SUDO_TAG.findall(right)})
        commands: list[str] = []
        command_segments = right.split(",")
        if len(command_segments) > SUDOERS_RULE_COMMAND_LIMIT:
            truncated = True
        for segment in command_segments[:SUDOERS_RULE_COMMAND_LIMIT]:
            cleaned = _SUDO_TAG.sub("", segment).strip()
            if cleaned:
                commands.append(bounded_text(cleaned, 512))
        all_commands = any(command.strip().casefold() == "all" for command in commands)
        signals: list[str] = []
        if "NOPASSWD" in tags:
            signals.append("nopasswd")
        if "SETENV" in tags:
            signals.append("setenv")
        if all_commands:
            signals.append("all_commands")
        if runas in {"ALL", "ALL:ALL"} or "ALL" in runas.split(":"):
            signals.append("runas_all")
        if any("*" in command for command in commands) or principal.strip() in {"ALL", "%sudo", "%admin"}:
            signals.append("broad_principal_or_wildcard")
        rules.append(
            {
                "principal": bounded_text(principal, 256),
                "host": bounded_text(host, 256),
                "runas": runas,
                "tags": tags,
                "commands": commands,
                "signals": sorted(set(signals)),
            }
        )
    return {
        "path": path,
        "includes": includes,
        "aliases": aliases,
        "rules": rules,
        "parse_errors": errors,
        "truncated": truncated,
    }


def inspect_host_linux(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    root = workspace_path(workspace, arguments.get("path") or ".", required=True)
    assert root is not None
    if not root.exists():
        raise CapabilityArgumentError("host baseline path does not exist")
    files, scan_truncated = _collect_files(root, workspace)
    issues: list[str] = []
    parsed: dict[str, list[dict[str, Any]]] = {
        "sshd_configs": [],
        "sudoers_files": [],
        "authorized_keys_files": [],
        "passwd_files": [],
        "shadow_files": [],
    }
    truncated = scan_truncated
    parsers = {
        "sshd": ("sshd_configs", _parse_sshd),
        "sudoers": ("sudoers_files", _parse_sudoers),
        "authorized_keys": ("authorized_keys_files", _parse_authorized_keys),
        "passwd": ("passwd_files", _parse_passwd),
        "shadow": ("shadow_files", _parse_shadow),
    }
    total_files = 0
    for kind, paths in files.items():
        bucket, parser = parsers[kind]
        for path in paths[:256]:
            raise_if_deadline_expired()
            relative = path.relative_to(workspace.resolve()).as_posix()
            text, error = _read_text(path)
            if error:
                issues.append(f"{relative}: {error}")
                continue
            total_files += 1
            result = parser(text, relative)
            truncated = truncated or bool(result.get("truncated"))
            parsed[bucket].append(result)
        if len(paths) > 256:
            truncated = True
    recognized = any(parsed.values())
    if not recognized:
        issues.append("no supported Linux baseline files were found")
    return {
        "kind": "host_linux_baseline",
        "status": "ok",
        "summary": (
            f"Linux host baseline parsed {total_files} supported file(s)"
            if recognized
            else "no supported Linux host baseline files found"
        ),
        "payload": {
            "root": root.relative_to(workspace.resolve()).as_posix() if root != workspace.resolve() else ".",
            "recognized": recognized,
            "file_count": total_files,
            **parsed,
            "issues": issues,
            "limits": {
                "file_bytes": HOST_FILE_LIMIT,
                "scan_files": HOST_SCAN_FILE_LIMIT,
                "authorized_keys": AUTHORIZED_KEY_LIMIT,
                "accounts": PASSWD_LIMIT,
            },
            "truncated": truncated,
        },
    }


def build_host_baseline_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_host_linux(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="host-baseline",
            domains=("host", "linux", "baseline", "configuration"),
            description="Read-only Linux host security configuration and account baseline inspection.",
            capabilities=(
                descriptor(
                    "host.linux.config.inspect",
                    ("host", "linux", "baseline", "configuration"),
                    "Recursively inspect a workspace directory root (or one file) for sshd_config, sudoers, authorized_keys, passwd and shadow files. Returns bounded per-file results with relative paths and redacts key material and password hashes.",
                    input_schema={
                        "path": {"type": "string", "required": False, "description": "Workspace file or directory root to scan recursively (default workspace root)."},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "host.linux.config.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            },
        },
    )
