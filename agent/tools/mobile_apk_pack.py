from __future__ import annotations

import hashlib
import re
import struct
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_text, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


APK_FILE_LIMIT = 256 * 1024 * 1024
MANIFEST_LIMIT = 4 * 1024 * 1024
ZIP_ENTRY_LIMIT = 20000
AXML_STRING_LIMIT = 50000
AXML_NODE_LIMIT = 20000
AXML_DEPTH_LIMIT = 32
DEX_HASH_BUDGET = 64 * 1024 * 1024
COMPONENT_LIMIT = 1000
DEEP_LINK_LIMIT = 1000
_DEX_NAME = re.compile(r"^classes\d*\.dex$")
_SIGNATURE_SUFFIXES = (".RSA", ".DSA", ".EC", ".SF")
_COMPONENT_TAGS = {
    "activity": "activity",
    "activity-alias": "activity_alias",
    "service": "service",
    "receiver": "receiver",
    "provider": "provider",
}


def _sha256_stream(handle, *, limit: int | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        raise_if_deadline_expired()
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if limit is not None and total > limit:
            raise CapabilityArgumentError("stream exceeds hash budget")
        digest.update(chunk)
    return digest.hexdigest(), total


def _decode_utf8_length(data: bytes, position: int) -> tuple[int, int]:
    if position >= len(data):
        raise CapabilityArgumentError("AXML string length is truncated")
    first = data[position]
    position += 1
    if first & 0x80:
        if position >= len(data):
            raise CapabilityArgumentError("AXML string length is truncated")
        return ((first & 0x7F) << 8) | data[position], position + 1
    return first, position


def _decode_utf16_length(data: bytes, position: int) -> tuple[int, int]:
    if position + 2 > len(data):
        raise CapabilityArgumentError("AXML UTF-16 string length is truncated")
    first = struct.unpack_from("<H", data, position)[0]
    position += 2
    if first & 0x8000:
        if position + 2 > len(data):
            raise CapabilityArgumentError("AXML UTF-16 string length is truncated")
        second = struct.unpack_from("<H", data, position)[0]
        return ((first & 0x7FFF) << 16) | second, position + 2
    return first, position


def _decode_string_pool(chunk: bytes) -> list[str]:
    if len(chunk) < 28:
        raise CapabilityArgumentError("AXML string pool is truncated")
    (
        chunk_type,
        header_size,
        chunk_size,
        string_count,
        style_count,
        flags,
        strings_start,
        _styles_start,
    ) = struct.unpack_from("<HHIIIIII", chunk, 0)
    if chunk_type != 0x0001 or chunk_size != len(chunk):
        raise CapabilityArgumentError("AXML string pool chunk is invalid")
    if header_size < 28 or string_count > AXML_STRING_LIMIT:
        raise CapabilityArgumentError("AXML string pool exceeds bounds")
    offsets_end = header_size + string_count * 4
    if offsets_end > len(chunk) or strings_start < offsets_end or strings_start > len(chunk):
        raise CapabilityArgumentError("AXML string pool offsets are invalid")
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{string_count}I", chunk, header_size) if string_count else ()
    strings: list[str] = []
    for index, offset in enumerate(offsets):
        if index % 1024 == 0:
            raise_if_deadline_expired()
        position = strings_start + offset
        if position >= len(chunk):
            raise CapabilityArgumentError("AXML string offset is outside the pool")
        if utf8:
            _utf16_length, position = _decode_utf8_length(chunk, position)
            byte_length, position = _decode_utf8_length(chunk, position)
            end = position + byte_length
            if end > len(chunk):
                raise CapabilityArgumentError("AXML UTF-8 string exceeds the pool")
            strings.append(chunk[position:end].decode("utf-8", "replace"))
        else:
            unit_length, position = _decode_utf16_length(chunk, position)
            end = position + unit_length * 2
            if end > len(chunk):
                raise CapabilityArgumentError("AXML UTF-16 string exceeds the pool")
            strings.append(chunk[position:end].decode("utf-16le", "replace"))
    return strings


def _typed_value(
    raw_index: int,
    data_type: int,
    data: int,
    strings: list[str],
) -> Any:
    if raw_index != 0xFFFFFFFF and raw_index < len(strings):
        return strings[raw_index]
    if data_type == 0:
        return None
    if data_type in {1, 2}:
        prefix = "@" if data_type == 1 else "?"
        return f"{prefix}0x{data:08x}"
    if data_type == 3:
        return strings[data] if data < len(strings) else f"@string/0x{data:08x}"
    if data_type == 4:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if data_type == 16:
        return data - (1 << 32) if data & 0x80000000 else data
    if data_type == 17:
        return f"0x{data:08x}"
    if data_type == 18:
        return bool(data)
    return f"<typed:{data_type}:0x{data:08x}>"


def _parse_axml(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    if len(data) < 8:
        raise CapabilityArgumentError("AXML document is truncated")
    chunk_type, header_size, document_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003 or header_size < 8 or document_size > len(data):
        raise CapabilityArgumentError("AXML document header is invalid")
    strings: list[str] | None = None
    roots: list[dict[str, Any]] = []
    stack: list[dict[str, Any] | None] = []
    node_count = 0
    truncated = False
    position = header_size
    while position < document_size:
        if position % 1024 == 0:
            raise_if_deadline_expired()
        if position + 8 > document_size:
            raise CapabilityArgumentError("AXML chunk header is truncated")
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, position)
        if chunk_size < 8 or position + chunk_size > document_size or chunk_header_size > chunk_size:
            raise CapabilityArgumentError("AXML chunk size is invalid")
        chunk = data[position : position + chunk_size]
        if chunk_type == 0x0001:
            strings = _decode_string_pool(chunk)
        elif chunk_type == 0x0102:
            if strings is None:
                raise CapabilityArgumentError("AXML element precedes its string pool")
            if chunk_header_size + 20 > len(chunk):
                raise CapabilityArgumentError("AXML start-element header is truncated")
            (
                _namespace,
                name_index,
                attribute_start,
                attribute_size,
                attribute_count,
                _id_index,
                _class_index,
                _style_index,
            ) = struct.unpack_from("<IIHHHHHH", chunk, chunk_header_size)
            if attribute_size < 20:
                raise CapabilityArgumentError("AXML attribute size is invalid")
            attribute_base = chunk_header_size + attribute_start
            if attribute_base + attribute_count * attribute_size > len(chunk):
                raise CapabilityArgumentError("AXML attribute table is truncated")
            attributes: dict[str, Any] = {}
            for attribute_index in range(min(attribute_count, 256)):
                offset = attribute_base + attribute_index * attribute_size
                (
                    _attr_namespace,
                    attr_name_index,
                    raw_index,
                    _typed_size,
                    _reserved,
                    data_type,
                    typed_data,
                ) = struct.unpack_from("<IIIHBBI", chunk, offset)
                if attr_name_index >= len(strings):
                    continue
                attributes[strings[attr_name_index]] = _typed_value(
                    raw_index,
                    data_type,
                    typed_data,
                    strings,
                )
            if attribute_count > 256:
                truncated = True
            node_name = strings[name_index] if name_index < len(strings) else ""
            depth = len(stack) + 1
            node_count += 1
            if depth > AXML_DEPTH_LIMIT or node_count > AXML_NODE_LIMIT:
                truncated = True
                stack.append(None)
            else:
                node = {"name": node_name, "attributes": attributes, "children": []}
                parent = next((item for item in reversed(stack) if item is not None), None)
                if parent is None:
                    roots.append(node)
                else:
                    parent["children"].append(node)
                stack.append(node)
        elif chunk_type == 0x0103:
            if stack:
                stack.pop()
        position += chunk_size
    if strings is None:
        raise CapabilityArgumentError("AXML document contains no string pool")
    if not roots:
        raise CapabilityArgumentError("AXML document contains no root element")
    return roots, truncated


def _local_name(value: str) -> str:
    return value.rsplit("}", 1)[-1]


def _xml_to_nodes(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise CapabilityArgumentError("AndroidManifest XML must not declare DTD or entities")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise CapabilityArgumentError("AndroidManifest.xml is not valid XML") from exc
    count = 0
    truncated = False

    def convert(element: ET.Element, depth: int) -> dict[str, Any] | None:
        nonlocal count, truncated
        count += 1
        if depth > AXML_DEPTH_LIMIT or count > AXML_NODE_LIMIT:
            truncated = True
            return None
        attributes = {
            _local_name(str(key)): bounded_text(value, 2048)
            for key, value in element.attrib.items()
        }
        children: list[dict[str, Any]] = []
        for child in list(element):
            converted = convert(child, depth + 1)
            if converted is not None:
                children.append(converted)
        return {
            "name": _local_name(str(element.tag)),
            "attributes": attributes,
            "children": children,
        }

    node = convert(root, 1)
    return [node] if node is not None else [], truncated


def _bool_value(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    lowered = bounded_text(value, 32).casefold()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    return None


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    text = bounded_text(value, 64)
    if text.isdigit():
        return int(text)
    if text.startswith(("0x", "0X")):
        try:
            return int(text, 16)
        except ValueError:
            return None
    return None


def _text_value(value: Any, limit: int = 1024) -> str:
    if value is None or isinstance(value, (Mapping, list, tuple)):
        return ""
    return bounded_text(value, limit)


def _walk_nodes(node: Mapping[str, Any]):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        children = current.get("children") or ()
        stack.extend(reversed(children))


def _project_manifest(
    roots: list[dict[str, Any]],
) -> tuple[dict[str, Any], bool]:
    manifest = next((item for item in roots if item["name"] == "manifest"), None)
    if manifest is None:
        raise CapabilityArgumentError("Android manifest root element must be manifest")
    attrs = manifest.get("attributes") or {}
    truncated = False
    nodes = list(_walk_nodes(manifest))
    uses_sdk = next((item for item in nodes if item["name"] == "uses-sdk"), None)
    sdk_attrs = uses_sdk.get("attributes") if uses_sdk else {}
    sdk_attrs = sdk_attrs if isinstance(sdk_attrs, Mapping) else {}
    permissions_requested: list[str] = []
    permissions_declared: list[str] = []
    features: list[dict[str, Any]] = []
    uses_libraries: list[str] = []
    deep_link_total = 0
    for node in nodes:
        node_attrs = node.get("attributes") or {}
        if node["name"] in {"uses-permission", "uses-permission-sdk-23"}:
            name = _text_value(node_attrs.get("name"), 512)
            if name:
                if len(permissions_requested) < 1024:
                    permissions_requested.append(name)
                else:
                    truncated = True
        elif node["name"] == "permission":
            name = _text_value(node_attrs.get("name"), 512)
            if name:
                if len(permissions_declared) < 512:
                    permissions_declared.append(name)
                else:
                    truncated = True
        elif node["name"] == "uses-feature":
            name = _text_value(node_attrs.get("name"), 512)
            if name:
                if len(features) < 256:
                    features.append(
                        {
                            "name": name,
                            "required": _bool_value(node_attrs.get("required"))
                            if node_attrs.get("required") is not None
                            else True,
                        }
                    )
                else:
                    truncated = True
        elif node["name"] == "uses-library":
            name = _text_value(node_attrs.get("name"), 512)
            if name:
                if len(uses_libraries) < 128:
                    uses_libraries.append(name)
                else:
                    truncated = True
    application = next(
        (item for item in manifest.get("children", ()) if item["name"] == "application"),
        None,
    )
    app_attrs = application.get("attributes") if application else {}
    app_attrs = app_attrs if isinstance(app_attrs, Mapping) else {}
    components: list[dict[str, Any]] = []
    if application is not None:
        for child in application.get("children", ()):
            component_type = _COMPONENT_TAGS.get(child["name"])
            if component_type is None:
                continue
            if len(components) >= COMPONENT_LIMIT:
                truncated = True
                break
            child_attrs = child.get("attributes") or {}
            intent_filters = [
                item
                for item in child.get("children", ())
                if item["name"] == "intent-filter"
            ]
            actions: set[str] = set()
            categories: set[str] = set()
            deep_links: list[dict[str, str]] = []
            for intent_filter in intent_filters:
                for item in intent_filter.get("children", ()):
                    item_attrs = item.get("attributes") or {}
                    if item["name"] == "action":
                        action = _text_value(item_attrs.get("name"), 512)
                        if action:
                            if len(actions) < 64:
                                actions.add(action)
                            else:
                                truncated = True
                    elif item["name"] == "category":
                        category = _text_value(item_attrs.get("name"), 512)
                        if category:
                            if len(categories) < 64:
                                categories.add(category)
                            else:
                                truncated = True
                    elif item["name"] == "data":
                        deep_link_total += 1
                        if deep_link_total <= DEEP_LINK_LIMIT:
                            deep_links.append(
                                {
                                    "scheme": _text_value(item_attrs.get("scheme"), 128),
                                    "host": _text_value(item_attrs.get("host"), 512),
                                    "port": _text_value(item_attrs.get("port"), 32),
                                    "path": _text_value(item_attrs.get("path"), 512),
                                    "path_prefix": _text_value(item_attrs.get("pathPrefix"), 512),
                                    "path_pattern": _text_value(item_attrs.get("pathPattern"), 512),
                                    "mime_type": _text_value(item_attrs.get("mimeType"), 256),
                                }
                            )
                        else:
                            truncated = True
            authorities = [
                item.strip()
                for item in _text_value(child_attrs.get("authorities"), 2048).split(",")
                if item.strip()
            ][:64]
            if len(
                [
                    item
                    for item in _text_value(child_attrs.get("authorities"), 2048).split(",")
                    if item.strip()
                ]
            ) > 64:
                truncated = True
            components.append(
                {
                    "type": component_type,
                    "name": _text_value(child_attrs.get("name"), 512),
                    "exported_declared": _bool_value(child_attrs.get("exported")),
                    "permission": _text_value(child_attrs.get("permission"), 512),
                    "process": _text_value(child_attrs.get("process"), 512),
                    "authorities": authorities,
                    "has_intent_filter": bool(intent_filters),
                    "intent_filter_count": len(intent_filters),
                    "actions": sorted(actions),
                    "categories": sorted(categories),
                    "deep_links": deep_links,
                }
            )
    debuggable = _bool_value(app_attrs.get("debuggable"))
    manifest_data = {
        "package": _text_value(attrs.get("package"), 512),
        "version_code": _int_value(attrs.get("versionCode")),
        "version_name": _text_value(attrs.get("versionName"), 256),
        "compile_sdk": _int_value(attrs.get("compileSdkVersion")),
        "min_sdk": _int_value(sdk_attrs.get("minSdkVersion")),
        "target_sdk": _int_value(sdk_attrs.get("targetSdkVersion")),
        "permissions_requested": sorted(set(permissions_requested)),
        "permissions_declared": sorted(set(permissions_declared)),
        "uses_features": features,
        "uses_libraries": sorted(set(uses_libraries)),
        "application": {
            "name": _text_value(app_attrs.get("name"), 512),
            "debuggable": bool(debuggable) if debuggable is not None else False,
            "debuggable_declared": debuggable is not None,
            "allow_backup": _bool_value(app_attrs.get("allowBackup")),
            "uses_cleartext_traffic": _bool_value(app_attrs.get("usesCleartextTraffic")),
            "network_security_config": _text_value(app_attrs.get("networkSecurityConfig"), 512),
            "permission": _text_value(app_attrs.get("permission"), 512),
        },
        "components": components,
    }
    return manifest_data, truncated


def _hash_apk_and_detect_signing_block(path: Path) -> tuple[str, bool]:
    digest = hashlib.sha256()
    tail = bytearray()
    with path.open("rb") as handle:
        while True:
            raise_if_deadline_expired()
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            tail.extend(chunk)
            if len(tail) > 4 * 1024 * 1024:
                del tail[: len(tail) - 4 * 1024 * 1024]
    return digest.hexdigest(), b"APK Sig Block 42" in bytes(tail)


def _read_zip_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    if info.file_size > max_bytes:
        raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
    try:
        with archive.open(info) as handle:
            data = handle.read(max_bytes + 1)
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        raise CapabilityArgumentError(f"{label} could not be read") from exc
    if len(data) > max_bytes:
        raise CapabilityArgumentError(f"{label} exceeds {max_bytes} bytes")
    return data


def inspect_apk(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    path = workspace_path(workspace, arguments.get("path"), required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError("APK path must be a workspace file")
    size = path.stat().st_size
    if size > APK_FILE_LIMIT:
        raise CapabilityArgumentError(f"APK exceeds {APK_FILE_LIMIT} bytes")
    apk_sha256, signing_magic = _hash_apk_and_detect_signing_block(path)
    source = f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise CapabilityArgumentError("APK input is not a valid ZIP archive") from exc
    with archive:
        infos = archive.infolist()
        truncated = len(infos) > ZIP_ENTRY_LIMIT
        scan = infos[:ZIP_ENTRY_LIMIT]
        manifest_info: zipfile.ZipInfo | None = None
        dex_infos: list[zipfile.ZipInfo] = []
        signature_files: set[str] = set()
        native_libs: dict[str, list[str]] = {}
        native_counts: Counter[str] = Counter()
        assets_count = 0
        declared_uncompressed = 0
        for index, info in enumerate(scan):
            if index % 512 == 0:
                raise_if_deadline_expired()
            name = info.filename.replace("\\", "/")
            declared_uncompressed += max(0, int(info.file_size))
            if name == "AndroidManifest.xml" and manifest_info is None:
                manifest_info = info
            if _DEX_NAME.match(name):
                dex_infos.append(info)
            if not info.is_dir():
                upper = name.upper()
                if upper.startswith("META-INF/") and upper.endswith(_SIGNATURE_SUFFIXES):
                    signature_files.add(bounded_text(name, 512))
                parts = name.split("/")
                if len(parts) >= 3 and parts[0] == "lib" and parts[-1].endswith(".so"):
                    abi = bounded_text(parts[1], 64)
                    native_counts[abi] += 1
                    bucket = native_libs.setdefault(abi, [])
                    if len(bucket) < 64:
                        bucket.append(bounded_text(parts[-1], 256))
                    else:
                        truncated = True
                if name.startswith("assets/") or name.startswith("res/raw/"):
                    assets_count += 1
        if manifest_info is None:
            raise CapabilityArgumentError("APK does not contain AndroidManifest.xml")
        manifest_bytes = _read_zip_member(
            archive,
            manifest_info,
            max_bytes=MANIFEST_LIMIT,
            label="AndroidManifest.xml",
        )
        dex_files: list[dict[str, Any]] = []
        dex_budget_used = 0
        for info in sorted(dex_infos, key=lambda item: item.filename)[:512]:
            digest = ""
            remaining = DEX_HASH_BUDGET - dex_budget_used
            if info.file_size <= remaining:
                try:
                    with archive.open(info) as handle:
                        digest, read_bytes = _sha256_stream(handle, limit=remaining)
                    dex_budget_used += read_bytes
                except CapabilityArgumentError:
                    truncated = True
            else:
                truncated = True
            dex_files.append(
                {
                    "name": bounded_text(info.filename, 512),
                    "size": int(info.file_size),
                    "sha256": digest,
                }
            )
        if len(dex_infos) > 512 or len(signature_files) > 128:
            truncated = True
    stripped = manifest_bytes.lstrip(b"\xef\xbb\xbf \t\r\n")
    if manifest_bytes.startswith(b"\x03\x00\x08\x00"):
        roots, manifest_truncated = _parse_axml(manifest_bytes)
        manifest_encoding = "android_binary_xml"
    elif stripped.startswith(b"<"):
        roots, manifest_truncated = _xml_to_nodes(stripped)
        manifest_encoding = "xml"
    else:
        raise CapabilityArgumentError("AndroidManifest.xml has an unsupported encoding")
    manifest, projection_truncated = _project_manifest(roots)
    truncated = bool(truncated or manifest_truncated or projection_truncated)
    return {
        "kind": "mobile_apk",
        "status": "ok",
        "summary": (
            f"APK {manifest.get('package') or '<unknown>'} contains "
            f"{len(dex_files)} DEX file(s) and {len(manifest.get('components') or ())} component(s)"
        ),
        "payload": {
            "source": source,
            "sha256": apk_sha256,
            "size": size,
            "entry_count": len(infos),
            "declared_uncompressed_bytes": declared_uncompressed,
            "manifest_encoding": manifest_encoding,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "manifest": manifest,
            "dex_files": dex_files,
            "native_libs": {
                abi: sorted(names)
                for abi, names in sorted(native_libs.items())
            },
            "native_lib_counts": dict(sorted(native_counts.items())),
            "assets_count": assets_count,
            "v1_signature_files": sorted(signature_files)[:128],
            "apk_signing_block_magic_in_tail": signing_magic,
            "limits": {
                "apk_bytes": APK_FILE_LIMIT,
                "manifest_bytes": MANIFEST_LIMIT,
                "zip_entries": ZIP_ENTRY_LIMIT,
                "axml_strings": AXML_STRING_LIMIT,
                "axml_nodes": AXML_NODE_LIMIT,
                "dex_hash_budget": DEX_HASH_BUDGET,
            },
            "truncated": truncated,
        },
    }


def build_mobile_apk_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_apk(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="mobile-apk",
            domains=("reverse", "binary", "mobile", "android", "apk"),
            description="Read-only APK, Android binary XML manifest and package structure inspection.",
            capabilities=(
                descriptor(
                    "mobile.apk.inspect",
                    ("reverse", "binary", "mobile", "android", "apk"),
                    "Inspect APK ZIP inventory, plain or binary AndroidManifest.xml, permissions, components, deep links, DEX files and native ABI content without extraction.",
                    input_schema={
                        "path": {"type": "string", "required": True},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "mobile.apk.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            },
        },
    )
