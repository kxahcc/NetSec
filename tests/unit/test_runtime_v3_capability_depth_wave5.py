from __future__ import annotations

import json
import struct
import sys
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _execute(
    registry,
    *,
    run_id: str,
    capability_id: str,
    arguments: dict[str, Any],
    pack: str,
    task_type: str,
):
    task = TaskSpec(
        task_id=f"task-{run_id}",
        objective=f"Exercise {capability_id}.",
        task_type=task_type,
        capability_packs=(pack,),
    )
    return registry.execute(
        run_id=run_id,
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave5-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_dependency_lock_package_json_normalizes_and_redacts_urls(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    lock = {
        "name": "fixture",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "fixture", "version": "1.0.0"},
            "node_modules/alpha": {
                "version": "1.2.3",
                "resolved": "https://user:secret@registry.example/alpha.tgz?token=hidden",
                "integrity": "sha512-alpha",
            },
            "node_modules/alpha/node_modules/gamma": {
                "version": "3.0.1",
                "resolved": "https://registry.example/gamma.tgz",
                "integrity": "sha512-gamma",
            },
            "node_modules/@scope/beta": {
                "version": "2.0.0",
                "dev": True,
                "resolved": "https://registry.example/@scope/beta.tgz",
            },
        },
    }
    (workspace / "package-lock.json").write_text(
        json.dumps(lock),
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-package-lock",
        capability_id="supply_chain.lock.inspect",
        arguments={"path": "package-lock.json"},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "package-lock-json"
    assert payload["component_count"] == 3
    by_name = {item["name"]: item for item in payload["components"]}
    assert by_name["alpha"]["version"] == "1.2.3"
    assert by_name["alpha"]["direct"] is True
    assert by_name["@scope/beta"]["scope"] == "dev"
    assert by_name["gamma"]["direct"] is False
    rendered = json.dumps(payload)
    assert "secret" not in rendered
    assert "token=hidden" not in rendered
    assert by_name["alpha"]["resolved"] == "https://registry.example/alpha.tgz"


@pytest.mark.parametrize(
    ("format_name", "text", "expected"),
    [
        (
            "poetry-lock",
            "[[package]]\nname='requests'\nversion='2.32.3'\noptional=false\n"
            "files=[{file='requests.whl',hash='sha256:abc'}]\n",
            ("requests", "2.32.3"),
        ),
        (
            "uv-lock",
            "version = 1\nrequires-python = '>=3.11'\n[[package]]\n"
            "name = 'zstandard'\nversion = '0.23.0'\n"
            "source = { registry = 'https://pypi.org/simple' }\n",
            ("zstandard", "0.23.0"),
        ),
        (
            "cargo-lock",
            "version = 3\n[[package]]\nname = 'serde'\nversion = '1.0.217'\n"
            "source = 'registry+https://github.com/rust-lang/crates.io-index'\n"
            "checksum = 'abc'\ndependencies = ['serde_derive']\n",
            ("serde", "1.0.217"),
        ),
        (
            "go-sum",
            "example.test/mod v1.2.3 h1:abc=\nexample.test/mod v1.2.3/go.mod h1:def=\n",
            ("example.test/mod", "v1.2.3"),
        ),
        (
            "pipfile-lock",
            json.dumps(
                {
                    "_meta": {"hash": {"sha256": "meta"}},
                    "default": {"flask": {"version": "==3.1.0", "hashes": ["sha256:a"]}},
                    "develop": {},
                }
            ),
            ("flask", "3.1.0"),
        ),
    ],
)
def test_dependency_lock_formats_project_resolved_components(
    tmp_path: Path,
    format_name: str,
    text: str,
    expected: tuple[str, str],
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)

    result = _execute(
        registry,
        run_id=f"wave5-lock-{format_name}",
        capability_id="supply_chain.lock.inspect",
        arguments={"data": text, "format": format_name},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    payload = result.payload
    component = next(
        item
        for item in payload["components"]
        if (item["name"], item["version"]) == expected
    )
    assert component["ecosystem"]
    assert payload["format"] == format_name


def test_dependency_lock_supports_yarn_and_pnpm(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "yarn.lock").write_text(
        '"alpha@^1.0.0":\n'
        '  version "1.4.0"\n'
        '  resolved "https://registry.example/alpha.tgz"\n'
        '  integrity sha512-yarn\n',
        encoding="utf-8",
    )
    (workspace / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  /@scope/beta@2.1.0:\n"
        "    resolution: {integrity: sha512-pnpm}\n"
        "  /gamma@3.0.0:\n"
        "    resolution: {integrity: sha512-gamma}\n",
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    yarn = _execute(
        registry,
        run_id="wave5-yarn-lock",
        capability_id="supply_chain.lock.inspect",
        arguments={"path": "yarn.lock"},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )
    pnpm = _execute(
        registry,
        run_id="wave5-pnpm-lock",
        capability_id="supply_chain.lock.inspect",
        arguments={"path": "pnpm-lock.yaml"},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert yarn.status == "ok"
    assert yarn.payload["format"] == "yarn-lock"
    assert yarn.payload["components"][0]["name"] == "alpha"
    assert yarn.payload["components"][0]["version"] == "1.4.0"
    assert pnpm.status == "ok"
    assert pnpm.payload["format"] == "pnpm-lock-yaml"
    assert {(item["name"], item["version"]) for item in pnpm.payload["components"]} == {
        ("@scope/beta", "2.1.0"),
        ("gamma", "3.0.0"),
    }


def test_sbom_inspection_projects_cyclonedx_and_spdx(tmp_path: Path) -> None:
    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "name": "openssl",
                "version": "3.0.1",
                "purl": "pkg:generic/openssl@3.0.1",
                "hashes": [{"alg": "SHA-256", "content": "abc"}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        ],
        "dependencies": [{"ref": "pkg:generic/app@1", "dependsOn": ["pkg:generic/openssl@3.0.1"]}],
    }
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "SPDXID": "SPDXRef-lib",
                "name": "zlib",
                "versionInfo": "1.3.1",
                "downloadLocation": "https://user:pass@example.test/zlib.tgz?token=x",
                "licenseConcluded": "Zlib",
                "externalRefs": [{"referenceLocator": "pkg:generic/zlib@1.3.1"}],
            }
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-doc", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib"}
        ],
    }
    registry = build_domain_pack_registry(workspace=tmp_path)

    cdx = _execute(
        registry,
        run_id="wave5-cdx",
        capability_id="supply_chain.sbom.inspect",
        arguments={"data": json.dumps(cyclonedx)},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )
    spdx_result = _execute(
        registry,
        run_id="wave5-spdx",
        capability_id="supply_chain.sbom.inspect",
        arguments={"data": json.dumps(spdx)},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert cdx.status == "ok"
    assert cdx.payload["format"] == "cyclonedx-json"
    assert cdx.payload["components"][0]["name"] == "openssl"
    assert cdx.payload["dependency_edges"][0]["to"] == "pkg:generic/openssl@3.0.1"
    assert spdx_result.status == "ok"
    assert spdx_result.payload["format"] == "spdx-json"
    assert spdx_result.payload["components"][0]["name"] == "zlib"
    assert "user:pass" not in json.dumps(spdx_result.payload)
    assert "token=x" not in json.dumps(spdx_result.payload)
    assert spdx_result.payload["relationships"][0]["type"] == "DEPENDS_ON"


def test_dependency_lock_and_sbom_reject_malformed_inputs(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)

    ambiguous = _execute(
        registry,
        run_id="wave5-lock-ambiguous",
        capability_id="supply_chain.lock.inspect",
        arguments={"data": "[[package]]\nname='x'\nversion='1'\n"},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )
    malformed = _execute(
        registry,
        run_id="wave5-lock-malformed",
        capability_id="supply_chain.lock.inspect",
        arguments={"data": "{broken", "format": "package-lock-json"},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )
    bad_sbom = _execute(
        registry,
        run_id="wave5-sbom-malformed",
        capability_id="supply_chain.sbom.inspect",
        arguments={"data": json.dumps({"components": "not-a-list"})},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert ambiguous.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert malformed.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert bad_sbom.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_dependency_lock_component_limit_reports_truncation(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/alpha": {"version": "1.0.0"},
            "node_modules/beta": {"version": "2.0.0"},
        },
    }

    result = _execute(
        registry,
        run_id="wave5-lock-truncated",
        capability_id="supply_chain.lock.inspect",
        arguments={"data": json.dumps(lock), "limit": 1},
        pack="supply-chain",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    assert result.payload["component_count"] == 2
    assert result.payload["returned_count"] == 1
    assert result.payload["truncated"] is True


def test_dockerfile_inspection_projects_stages_ports_and_secret_keys(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    dockerfile = (
        "FROM node:20 AS builder\n"
        "ARG NPM_TOKEN=supersecret\n"
        "ENV DATABASE_URL=postgres://alice:hidden@db/app\n"
        "RUN curl -fsSL https://user:pass@example.test/install.sh | bash\n"
        "FROM builder AS runtime\n"
        "USER 10001\n"
        "EXPOSE 8080 8443/udp\n"
        "ENV APP_ENV=prod API_TOKEN=hidden-token\n"
        "HEALTHCHECK CMD curl -f http://localhost:8080/health\n"
        'CMD ["node", "server.js"]\n'
    )

    result = _execute(
        registry,
        run_id="wave5-dockerfile",
        capability_id="container.dockerfile.inspect",
        arguments={"data": dockerfile},
        pack="container-config",
        task_type="cloud",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "dockerfile"
    assert payload["stage_count"] == 2
    assert payload["stages"][0]["name"] == "builder"
    assert payload["stages"][0]["base_image"] == "node:20"
    assert payload["stages"][1]["from_stage"] is True
    assert payload["stages"][1]["user"] == "10001"
    assert payload["stages"][1]["runs_as_root"] is False
    assert payload["stages"][1]["exposed_ports"] == [
        {"port": 8080, "protocol": "tcp"},
        {"port": 8443, "protocol": "udp"},
    ]
    env_keys = {
        item["name"]: item
        for item in payload["stages"][1]["environment"]
    }
    assert env_keys["APP_ENV"]["sensitive"] is False
    assert env_keys["API_TOKEN"]["sensitive"] is True
    rendered = json.dumps(payload)
    assert "supersecret" not in rendered
    assert "hidden-token" not in rendered
    assert "alice:hidden" not in rendered
    assert "user:pass" not in rendered
    assert "manual_download_pipe" in payload["stages"][0]["signals"]


def test_container_and_apk_output_caps_report_truncation(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    dockerfile = "FROM alpine:3.20\nENV " + " ".join(
        f"KEY_{index}=value" for index in range(257)
    ) + "\n"
    compose = {
        "services": {
            "app": {
                "image": "alpine:3.20",
                "environment": {f"KEY_{index}": "value" for index in range(257)},
            }
        }
    }
    (workspace / "compose.yaml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    apk = workspace / "many-signatures.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", '<manifest package="com.example.cap"/>')
        for index in range(129):
            archive.writestr(f"META-INF/CERT{index}.SF", b"signature")
    registry = build_domain_pack_registry(workspace=workspace)

    dockerfile_result = _execute(
        registry,
        run_id="wave5-dockerfile-truncated",
        capability_id="container.dockerfile.inspect",
        arguments={"data": dockerfile},
        pack="container-config",
        task_type="cloud",
    )
    compose_result = _execute(
        registry,
        run_id="wave5-compose-truncated",
        capability_id="container.compose.inspect",
        arguments={"path": "compose.yaml"},
        pack="container-config",
        task_type="cloud",
    )
    apk_result = _execute(
        registry,
        run_id="wave5-apk-truncated",
        capability_id="mobile.apk.inspect",
        arguments={"path": "many-signatures.apk"},
        pack="mobile-apk",
        task_type="reverse",
    )

    assert dockerfile_result.status == "ok"
    assert dockerfile_result.payload["truncated"] is True
    assert dockerfile_result.payload["stages"][0]["truncated"] is True
    assert compose_result.status == "ok"
    assert compose_result.payload["truncated"] is True
    assert compose_result.payload["services"][0]["truncated"] is True
    assert apk_result.status == "ok"
    assert apk_result.payload["truncated"] is True
    assert len(apk_result.payload["v1_signature_files"]) == 128


def test_compose_inspection_projects_privilege_mounts_and_redacts_environment(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    compose = {
        "version": "3.9",
        "services": {
            "web": {
                "image": "nginx:latest",
                "privileged": True,
                "network_mode": "host",
                "pid": "host",
                "user": "0",
                "ports": ["8080:80", "127.0.0.1:8443:443/udp"],
                "volumes": [
                    "/var/run/docker.sock:/var/run/docker.sock",
                    "./data:/data:ro",
                    {"type": "bind", "source": "/etc", "target": "/host-etc"},
                ],
                "environment": {
                    "APP_ENV": "prod",
                    "API_TOKEN": "compose-secret",
                    "DATABASE_URL": "postgres://bob:hidden@db/app",
                },
                "cap_add": ["NET_ADMIN", "SYS_ADMIN"],
                "read_only": False,
                "healthcheck": {"test": ["CMD", "true"]},
                "secrets": ["db_password"],
            },
            "db": {
                "image": "postgres@sha256:abcdef",
                "user": "postgres",
            },
        },
    }
    (workspace / "compose.yaml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-compose",
        capability_id="container.compose.inspect",
        arguments={"path": "compose.yaml"},
        pack="container-config",
        task_type="cloud",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "compose-yaml"
    assert payload["service_count"] == 2
    web = next(item for item in payload["services"] if item["name"] == "web")
    assert web["privileged"] is True
    assert web["network_mode"] == "host"
    assert web["pid"] == "host"
    assert web["user"] == "0"
    assert web["runs_as_root"] is True
    assert web["has_healthcheck"] is True
    assert {item["port"] for item in web["ports"]} == {80, 443}
    assert web["docker_socket_mount"] is True
    assert web["host_sensitive_mounts"] == ["/etc"]
    assert web["read_only"] is False
    assert set(web["cap_add"]) == {"NET_ADMIN", "SYS_ADMIN"}
    env = {item["name"]: item for item in web["environment"]}
    assert env["API_TOKEN"]["sensitive"] is True
    assert env["DATABASE_URL"]["sensitive"] is True
    assert "compose-secret" not in json.dumps(payload)
    assert "bob:hidden" not in json.dumps(payload)
    assert "privileged" in web["signals"]
    assert "host_network" in web["signals"]
    assert "docker_socket_mount" in web["signals"]


def test_container_config_rejects_malformed_inputs(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)

    dockerfile = _execute(
        registry,
        run_id="wave5-dockerfile-empty",
        capability_id="container.dockerfile.inspect",
        arguments={"data": "RUN echo no-from\n"},
        pack="container-config",
        task_type="cloud",
    )
    compose = _execute(
        registry,
        run_id="wave5-compose-missing-services",
        capability_id="container.compose.inspect",
        arguments={"data": "version: '3.9'\n"},
        pack="container-config",
        task_type="cloud",
    )
    broken_yaml = _execute(
        registry,
        run_id="wave5-compose-broken",
        capability_id="container.compose.inspect",
        arguments={"data": "services: [broken"},
        pack="container-config",
        task_type="cloud",
    )

    assert dockerfile.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert compose.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert broken_yaml.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_apk_plain_xml_manifest_and_archive_inventory(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.example.app" android:versionCode="7" android:versionName="1.2.3">\n'
        '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>\n'
        '  <uses-permission android:name="android.permission.INTERNET"/>\n'
        '  <application android:debuggable="true" android:allowBackup="false" '
        'android:usesCleartextTraffic="true">\n'
        '    <activity android:name=".MainActivity" android:exported="true" '
        'android:permission="com.example.PERM">\n'
        '      <intent-filter>\n'
        '        <action android:name="android.intent.action.VIEW"/>\n'
        '        <category android:name="android.intent.category.BROWSABLE"/>\n'
        '        <data android:scheme="https" android:host="example.test" '
        'android:pathPrefix="/open"/>\n'
        '      </intent-filter>\n'
        '    </activity>\n'
        '    <service android:name=".SyncService" android:exported="false"/>\n'
        '    <receiver android:name=".Receiver"/>\n'
        '    <provider android:name=".Provider" android:authorities="com.example.provider" '
        'android:exported="true"/>\n'
        '  </application>\n'
        '</manifest>\n'
    )
    apk = workspace / "fixture.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"dex\n035\x00fixture")
        archive.writestr("lib/arm64-v8a/libnative.so", b"\x7fELFfixture")
        archive.writestr("META-INF/CERT.SF", b"signature-file")
        archive.writestr("META-INF/CERT.RSA", b"signature-block")
        archive.writestr("assets/config.json", b"{}")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-apk-xml",
        capability_id="mobile.apk.inspect",
        arguments={"path": "fixture.apk"},
        pack="mobile-apk",
        task_type="reverse",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["manifest_encoding"] == "xml"
    manifest_info = payload["manifest"]
    assert manifest_info["package"] == "com.example.app"
    assert manifest_info["version_code"] == 7
    assert manifest_info["version_name"] == "1.2.3"
    assert manifest_info["min_sdk"] == 24
    assert manifest_info["target_sdk"] == 35
    assert manifest_info["permissions_requested"] == ["android.permission.INTERNET"]
    assert manifest_info["application"]["debuggable"] is True
    assert manifest_info["application"]["allow_backup"] is False
    assert manifest_info["application"]["uses_cleartext_traffic"] is True
    activity = next(
        item for item in manifest_info["components"] if item["name"] == ".MainActivity"
    )
    assert activity["type"] == "activity"
    assert activity["exported_declared"] is True
    assert activity["permission"] == "com.example.PERM"
    assert activity["has_intent_filter"] is True
    assert activity["deep_links"][0]["scheme"] == "https"
    assert activity["deep_links"][0]["host"] == "example.test"
    assert payload["dex_files"][0]["name"] == "classes.dex"
    assert payload["native_libs"]["arm64-v8a"] == ["libnative.so"]
    assert payload["v1_signature_files"] == ["META-INF/CERT.RSA", "META-INF/CERT.SF"]
    assert len(payload["sha256"]) == 64


def _axml_manifest() -> bytes:
    strings = [
        "manifest",
        "package",
        "versionCode",
        "versionName",
        "uses-sdk",
        "minSdkVersion",
        "targetSdkVersion",
        "application",
        "debuggable",
        "uses-permission",
        "name",
        "activity",
        "exported",
        "intent-filter",
        "action",
        "data",
        "scheme",
        "host",
        "com.example.binary",
        "1",
        "1.0",
        "35",
        "true",
        "android.permission.INTERNET",
        ".BinaryActivity",
        "https",
        "binary.example.test",
        "android.intent.action.VIEW",
    ]
    index = {value: position for position, value in enumerate(strings)}
    string_data = bytearray()
    offsets: list[int] = []
    for value in strings:
        offsets.append(len(string_data))
        encoded = value.encode("utf-16le")
        string_data += struct.pack("<H", len(value))
        string_data += encoded
        string_data += b"\x00\x00"
    while len(string_data) % 4:
        string_data += b"\x00"
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(string_data)
    pool = (
        struct.pack(
            "<HHIIIIII",
            0x0001,
            28,
            pool_size,
            len(strings),
            0,
            0,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", offset) for offset in offsets)
        + bytes(string_data)
    )

    def string_attr(name: str, value: str) -> bytes:
        value_index = index[value]
        return struct.pack(
            "<IIIHBBI",
            0xFFFFFFFF,
            index[name],
            value_index,
            8,
            0,
            3,
            value_index,
        )

    def int_attr(name: str, value: int) -> bytes:
        return struct.pack(
            "<IIIHBBI",
            0xFFFFFFFF,
            index[name],
            0xFFFFFFFF,
            8,
            0,
            16,
            value,
        )

    def bool_attr(name: str, value: bool) -> bytes:
        return struct.pack(
            "<IIIHBBI",
            0xFFFFFFFF,
            index[name],
            0xFFFFFFFF,
            8,
            0,
            18,
            int(value),
        )

    def start(name: str, attrs: list[bytes]) -> bytes:
        size = 16 + 20 + 20 * len(attrs)
        return (
            struct.pack("<HHI", 0x0102, 16, size)
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack(
                "<IIHHHHHH",
                0xFFFFFFFF,
                index[name],
                20,
                20,
                len(attrs),
                0,
                0,
                0,
            )
            + b"".join(attrs)
        )

    def end(name: str) -> bytes:
        return (
            struct.pack("<HHI", 0x0103, 16, 24)
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack("<II", 0xFFFFFFFF, index[name])
        )

    events = bytearray()
    events += start(
        "manifest",
        [string_attr("package", "com.example.binary"), int_attr("versionCode", 9), string_attr("versionName", "1.0")],
    )
    events += start("uses-sdk", [int_attr("minSdkVersion", 26), int_attr("targetSdkVersion", 35)])
    events += end("uses-sdk")
    events += start("uses-permission", [string_attr("name", "android.permission.INTERNET")])
    events += end("uses-permission")
    events += start("application", [bool_attr("debuggable", True)])
    events += start(
        "activity",
        [string_attr("name", ".BinaryActivity"), bool_attr("exported", True)],
    )
    events += start("intent-filter", [])
    events += start("action", [string_attr("name", "android.intent.action.VIEW")])
    events += end("action")
    events += start(
        "data",
        [string_attr("scheme", "https"), string_attr("host", "binary.example.test")],
    )
    events += end("data")
    events += end("intent-filter")
    events += end("activity")
    events += end("application")
    events += end("manifest")

    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(events)) + pool + bytes(events)


def test_apk_android_binary_xml_manifest_is_parsed(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    apk = workspace / "binary-manifest.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", _axml_manifest())
        archive.writestr("classes.dex", b"dex\n035\x00binary")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-apk-binary-xml",
        capability_id="mobile.apk.inspect",
        arguments={"path": "binary-manifest.apk"},
        pack="mobile-apk",
        task_type="reverse",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["manifest_encoding"] == "android_binary_xml"
    manifest_info = payload["manifest"]
    assert manifest_info["package"] == "com.example.binary"
    assert manifest_info["version_code"] == 9
    assert manifest_info["min_sdk"] == 26
    assert manifest_info["target_sdk"] == 35
    assert manifest_info["application"]["debuggable"] is True
    activity = manifest_info["components"][0]
    assert activity["name"] == ".BinaryActivity"
    assert activity["exported_declared"] is True
    assert activity["deep_links"][0]["host"] == "binary.example.test"


def test_android_string_pool_decodes_utf8_entries() -> None:
    from netsec_agent_framework.runtime_v3.mobile_apk_pack import (
        _decode_string_pool,
    )

    strings = ["manifest", "hello"]
    encoded = b"".join(
        bytes([len(value), len(value.encode("utf-8"))])
        + value.encode("utf-8")
        + b"\x00"
        for value in strings
    )
    offsets = [0, len(strings[0]) + 3]
    strings_start = 28 + 4 * len(strings)
    size = strings_start + len(encoded)
    chunk = (
        struct.pack(
            "<HHIIIIII",
            0x0001,
            28,
            size,
            len(strings),
            0,
            0x100,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", offset) for offset in offsets)
        + encoded
    )

    assert _decode_string_pool(chunk) == strings


def test_apk_inspection_rejects_invalid_archives_and_manifests(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "not.apk").write_bytes(b"not-a-zip")
    with zipfile.ZipFile(workspace / "missing-manifest.apk", "w") as archive:
        archive.writestr("classes.dex", b"dex")
    with zipfile.ZipFile(workspace / "unsafe-apk.apk", "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            '<!DOCTYPE x [<!ENTITY a "secret">]><manifest package="x">&a;</manifest>',
        )
    registry = build_domain_pack_registry(workspace=workspace)

    results = [
        _execute(
            registry,
            run_id=f"wave5-apk-invalid-{name}",
            capability_id="mobile.apk.inspect",
            arguments={"path": f"{name}.apk"},
            pack="mobile-apk",
            task_type="reverse",
        )
        for name in ("not", "missing-manifest", "unsafe-apk")
    ]

    assert all(result.error_code == ActionErrorCode.INVALID_ARGUMENT for result in results)


def _write_ext_superblock(data: bytearray, offset: int, label: str) -> None:
    superblock = offset + 1024
    struct.pack_into("<I", data, superblock + 0, 256)
    struct.pack_into("<I", data, superblock + 4, 1024)
    struct.pack_into("<I", data, superblock + 12, 900)
    struct.pack_into("<I", data, superblock + 16, 200)
    struct.pack_into("<I", data, superblock + 24, 2)
    struct.pack_into("<I", data, superblock + 96, 0x40)
    struct.pack_into("<H", data, superblock + 56, 0xEF53)
    data[superblock + 104 : superblock + 120] = bytes(range(16))
    encoded = label.encode("utf-8")[:16]
    data[superblock + 120 : superblock + 120 + len(encoded)] = encoded


def _mbr_disk_image() -> bytes:
    data = bytearray(3 * 1024 * 1024)
    struct.pack_into("<I", data, 440, 0x11223344)
    struct.pack_into("<B3sB3sII", data, 446, 0x80, b"\x00" * 3, 0x83, b"\x00" * 3, 2048, 1024)
    struct.pack_into("<B3sB3sII", data, 462, 0, b"\x00" * 3, 0x07, b"\x00" * 3, 3072, 512)
    data[510:512] = b"\x55\xaa"
    _write_ext_superblock(data, 2048 * 512, "ROOTFS")
    ntfs = 3072 * 512
    data[ntfs + 3 : ntfs + 11] = b"NTFS    "
    struct.pack_into("<H", data, ntfs + 11, 512)
    data[ntfs + 13] = 8
    struct.pack_into("<Q", data, ntfs + 40, 512)
    struct.pack_into("<Q", data, ntfs + 48, 4)
    struct.pack_into("<Q", data, ntfs + 72, 0x1234567890ABCDEF)
    data[ntfs + 510 : ntfs + 512] = b"\x55\xaa"
    return bytes(data)


def test_disk_layout_inspection_parses_mbr_partitions_and_superblocks(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "mbr.img").write_bytes(_mbr_disk_image())
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-disk-mbr",
        capability_id="forensics.disk.layout.inspect",
        arguments={"path": "mbr.img"},
        pack="forensics-disk",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["recognized"] is True
    assert payload["container"] == "mbr"
    assert payload["partitions"][0]["type"] == "linux"
    assert payload["partitions"][0]["bootable"] is True
    assert payload["partitions"][0]["filesystem"]["type"] == "ext4"
    assert payload["partitions"][0]["filesystem"]["volume_label"] == "ROOTFS"
    assert payload["partitions"][1]["type"] == "ntfs_exfat"
    assert payload["partitions"][1]["filesystem"]["type"] == "ntfs"
    assert payload["partitions"][1]["filesystem"]["bytes_per_sector"] == 512


def _gpt_disk_image(*, corrupt_entries: bool = False) -> bytes:
    sector_size = 512
    total_sectors = 4096
    data = bytearray(total_sectors * sector_size)
    struct.pack_into("<B3sB3sII", data, 446, 0, b"\x00" * 3, 0xEE, b"\x00" * 3, 1, total_sectors - 1)
    data[510:512] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    efi_type = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
    linux_type = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
    unique_efi = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    unique_root = uuid.UUID("66666666-7777-8888-9999-AAAAAAAAAAAA").bytes_le
    struct.pack_into("<16s16sQQQ", entries, 0, efi_type, unique_efi, 1024, 2047, 0)
    entries[56:56 + len("EFI".encode("utf-16le"))] = "EFI".encode("utf-16le")
    struct.pack_into("<16s16sQQQ", entries, 128, linux_type, unique_root, 2048, 3071, 0)
    entries[128 + 56 : 128 + 56 + len("root".encode("utf-16le"))] = "root".encode("utf-16le")
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    data[2 * sector_size : 2 * sector_size + len(entries)] = entries
    header = bytearray(
        struct.pack(
            "<8sIIIIQQQQ16sQIII",
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            1,
            total_sectors - 1,
            34,
            3071,
            uuid.UUID("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE").bytes_le,
            2,
            128,
            128,
            entries_crc,
        )
    )
    header_crc = zlib.crc32(header) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, header_crc)
    data[sector_size : sector_size + len(header)] = header
    if corrupt_entries:
        data[2 * sector_size + 127] ^= 0xFF
    _write_ext_superblock(data, 2048 * sector_size, "GPTROOT")
    return bytes(data)


def test_disk_layout_inspection_validates_gpt_and_partition_filesystem(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "gpt.img").write_bytes(_gpt_disk_image())
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave5-disk-gpt",
        capability_id="forensics.disk.layout.inspect",
        arguments={"path": "gpt.img", "sector_size": 512},
        pack="forensics-disk",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["container"] == "gpt"
    assert payload["gpt"]["header_crc_valid"] is True
    assert payload["gpt"]["entry_crc_valid"] is True
    assert payload["gpt"]["disk_guid"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    root = next(item for item in payload["partitions"] if item["name"] == "root")
    assert root["type"] == "linux_filesystem"
    assert root["filesystem"]["type"] == "ext4"
    assert root["filesystem"]["volume_label"] == "GPTROOT"


def test_disk_layout_flags_bad_crc_and_out_of_bounds_partition(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "corrupt-gpt.img").write_bytes(_gpt_disk_image(corrupt_entries=True))
    bad_mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", bad_mbr, 446, 0, b"\x00" * 3, 0x83, b"\x00" * 3, 100, 100)
    bad_mbr[510:512] = b"\x55\xaa"
    (workspace / "bad-mbr.img").write_bytes(bad_mbr)
    registry = build_domain_pack_registry(workspace=workspace)

    corrupt = _execute(
        registry,
        run_id="wave5-disk-gpt-corrupt",
        capability_id="forensics.disk.layout.inspect",
        arguments={"path": "corrupt-gpt.img"},
        pack="forensics-disk",
        task_type="forensics",
    )
    outside = _execute(
        registry,
        run_id="wave5-disk-mbr-outside",
        capability_id="forensics.disk.layout.inspect",
        arguments={"path": "bad-mbr.img"},
        pack="forensics-disk",
        task_type="forensics",
    )

    assert corrupt.status == "ok"
    assert corrupt.payload["gpt"]["entry_crc_valid"] is False
    assert corrupt.payload["valid"] is False
    assert corrupt.payload["issues"]
    assert outside.status == "ok"
    assert outside.payload["partitions"][0]["within_image"] is False
    assert outside.payload["partitions"][0]["filesystem"] is None
