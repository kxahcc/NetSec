"""A key saved in the console must reach the MCP process that needs it.

Measured defect: Web Settings wrote MCP keys into the encrypted secret store and
nothing ever copied them into ``runtime/secrets/mcp-connectors.env``, which is
the only file the stdio launcher reads.  The console said "configured", the
connector started without its token, and no error was raised anywhere.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.mcp_secrets import (  # noqa: E402
    MCP_CONNECTOR_SECRETS,
    connector_credential_rows,
    configured_secret_names,
    connectors_needing,
    is_mcp_secret_name,
    mcp_process_environment,
    mirror_secret,
    mirror_secret_store,
    parse_dotenv,
    secret_names_for,
    unmirror_secret,
    tool_credential_status,
)

LAUNCHER = (
    Path(__file__).resolve().parents[2]
    / "deploy"
    / "scripts"
    / "kali"
    / "run-mcp-connector.sh"
)


class _Store:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = dict(values)

    def get_secret(self, name: str) -> str:
        return self._values.get(name, "")

    def set_secret(self, name: str, value: str) -> None:
        self._values[name] = value


def test_the_launcher_and_the_control_plane_agree_on_secret_names() -> None:
    """A drift here silently drops a credential, so it is pinned."""

    script = LAUNCHER.read_text(encoding="utf-8")
    for connector, names in MCP_CONNECTOR_SECRETS.items():
        block = re.search(
            rf"{re.escape(connector)}\)\s*\n\s*ALLOWED_SECRET_NAMES=\(([^)]*)\)", script
        )
        assert block is not None, f"launcher has no secret list for {connector}"
        declared = tuple(block.group(1).split())
        assert declared == names, f"{connector}: launcher={declared} python={names}"


def test_a_saved_mcp_key_is_mirrored_into_the_launcher_dotenv(tmp_path: Path) -> None:
    secret_file = tmp_path / "mcp-connectors.env"

    assert mirror_secret("GITHUB_TOKEN", "ghp_example", path=secret_file) is True
    assert mirror_secret("SHODAN_API_KEY", "shodan_example", path=secret_file) is True
    # A model-provider key must never leak into the MCP dotenv.
    assert mirror_secret("DEEPSEEK_API_KEY", "sk-example", path=secret_file) is False
    # Empty values are not "configured".
    assert mirror_secret("NVD_API_KEY", "", path=secret_file) is False

    assert parse_dotenv(secret_file.read_text(encoding="utf-8")) == {
        "GITHUB_TOKEN": "ghp_example",
        "SHODAN_API_KEY": "shodan_example",
    }
    assert configured_secret_names(path=secret_file) == ("GITHUB_TOKEN", "SHODAN_API_KEY")

    assert unmirror_secret("GITHUB_TOKEN", path=secret_file) is True
    assert configured_secret_names(path=secret_file) == ("SHODAN_API_KEY",)


def test_secret_path_does_not_depend_on_the_process_cwd(monkeypatch, tmp_path: Path) -> None:
    """A cwd-relative mirror is how "configured in the console" silently drifts
    from "present in the file the connector launcher reads"."""

    import os

    from netsec_control_plane.mcp_secrets import mcp_secret_path

    monkeypatch.delenv("NETSEC_MCP_SECRET_FILE", raising=False)
    monkeypatch.delenv("NETSEC_PROJECT_DIR", raising=False)
    resolved_from_repo = mcp_secret_path()
    monkeypatch.chdir(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert mcp_secret_path() == resolved_from_repo
    assert mcp_secret_path() != tmp_path / "runtime" / "secrets" / "mcp-connectors.env"

    # Documented overrides still win, and the launcher exports the one it reads.
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(tmp_path / "explicit.env"))
    assert mcp_secret_path() == tmp_path / "explicit.env"
    monkeypatch.delenv("NETSEC_MCP_SECRET_FILE")
    monkeypatch.setenv("NETSEC_PROJECT_DIR", str(tmp_path / "project"))
    assert mcp_secret_path() == tmp_path / "project" / "runtime" / "secrets" / "mcp-connectors.env"
    assert os.environ["NETSEC_PROJECT_DIR"] == str(tmp_path / "project")


def test_startup_sync_makes_preexisting_console_keys_effective(tmp_path: Path) -> None:
    secret_file = tmp_path / "mcp-connectors.env"
    store = _Store({"GITHUB_TOKEN": "ghp_old", "VT_API_KEY": "vt_key"})

    summary = mirror_secret_store(store, path=secret_file)

    assert "GITHUB_TOKEN" in summary["mirrored"]
    assert "VT_API_KEY" in summary["mirrored"]
    assert set(configured_secret_names(path=secret_file)) == {"GITHUB_TOKEN", "VT_API_KEY"}
    # Names nobody configured are reported, not invented.
    assert "osint:SHODAN_API_KEY" in summary["missing"]
    assert secret_names_for("osint")[0] == "SHODAN_API_KEY"
    assert connectors_needing("GITHUB_TOKEN") == ("github-security", "cve")
    assert is_mcp_secret_name("CENSYS_API_ID") is True
    assert is_mcp_secret_name("DEEPSEEK_API_KEY") is False


def test_connector_checks_report_which_credentials_are_present(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from netsec_control_plane import mcp_config

    secret_file = tmp_path / "mcp-connectors.env"
    mirror_secret("GITHUB_TOKEN", "ghp_example", path=secret_file)
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(secret_file))

    connector = mcp_config.MCPConnectorDocument(
        server_id="github-security",
        enabled=True,
        transport="stdio",
        command=("bash", "run-mcp-connector.sh", "github-security"),
        url=None,
        approval_status="approved",
    )
    checks = mcp_config._validate_connector(connector)
    credential = next((item for item in checks if item.check_id == "credential_configuration"), None)
    assert credential is not None, "the console must show which keys the connector needs"
    assert "GITHUB_TOKEN=configured" in credential.summary

    # A connector whose key is absent reports it as missing instead of silent.
    monkeypatch.delenv("NETSEC_MCP_SECRET_FILE", raising=False)
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(tmp_path / "empty.env"))
    missing_checks = mcp_config._validate_connector(connector)
    missing = next(item for item in missing_checks if item.check_id == "credential_configuration")
    assert "GITHUB_TOKEN=missing" in missing.summary
    assert missing.status == "warn"


def test_tool_level_credential_verdict_never_pretends_availability(tmp_path: Path) -> None:
    """A listed tool must say whether it is ready, degraded or blocked."""

    secret_file = tmp_path / "mcp-connectors.env"
    mirror_secret("GITHUB_TOKEN", "ghp_example", path=secret_file)

    ready = tool_credential_status(
        "github-security", "code_scan", "Scan a GitHub repository", path=secret_file
    )
    assert ready["mode"] == "ready"

    # A keyed tool whose key is absent is blocked, not "available with server".
    blocked = tool_credential_status(
        "osint", "shodan_host_lookup", "Shodan host lookup", path=secret_file
    )
    assert blocked["mode"] == "blocked"
    assert blocked["missing_required"] == ["SHODAN_API_KEY"]

    # NVD works without a key but at reduced rate: degraded, never blocked.
    degraded = tool_credential_status(
        "cve", "cve_by_product", "Look up CVEs for a product (NVD)", path=secret_file
    )
    assert degraded["mode"] == "degraded"
    assert degraded["missing_optional"] == ["NVD_API_KEY"]

    # A tool that never names a provider is not given a made-up verdict, and
    # short prefixes must not match inside other words ("host_" != "st_").
    unknown = tool_credential_status("cve", "circl_cve", "Query CIRCL CVE", path=secret_file)
    assert unknown["mode"] == "ready"
    assert unknown["source"] == "unknown"
    assert tool_credential_status("osint", "dns_lookup", "DNS records", path=secret_file)["mode"] == "ready"


def test_connector_credential_rows_are_frontend_ready(monkeypatch, tmp_path: Path) -> None:
    secret_file = tmp_path / "mcp-connectors.env"
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(secret_file))
    mirror_secret("SHODAN_API_KEY", "shodan_example", path=secret_file)

    rows = {row["name"]: row for row in connector_credential_rows("osint", path=secret_file)}
    assert rows["SHODAN_API_KEY"]["configured"] is True
    assert rows["SHODAN_API_KEY"]["required"] is True
    assert rows["SHODAN_API_KEY"]["source_url"].startswith("https://")
    assert rows["SHODAN_API_KEY"]["purpose"]
    assert rows["VT_API_KEY"]["configured"] is False
    assert rows["VT_API_KEY"]["required"] is False


def test_custom_mcp_credential_is_mirrored_and_child_environment_is_minimal(
    monkeypatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "model-provider-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "another-model-secret")
    secret_file = tmp_path / "mcp-connectors.env"

    assert mirror_secret(
        "ACME_API_KEY",
        "acme-example",
        path=secret_file,
        allowed_names=("ACME_API_KEY",),
    ) is True
    env = mcp_process_environment(
        "competition-tools",
        extra_names=("ACME_API_KEY",),
        path=secret_file,
    )

    assert env["ACME_API_KEY"] == "acme-example"
    assert "DEEPSEEK_API_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert env["NETSEC_MCP_ALLOWED_SECRETS"] == "ACME_API_KEY"
    assert env["NETSEC_MCP_SECRET_FILE"] == str(secret_file)

    rows = {
        row["name"]: row
        for row in connector_credential_rows(
            "competition-tools",
            extra_names=("ACME_API_KEY",),
            path=secret_file,
        )
    }
    assert rows["ACME_API_KEY"]["configured"] is True


def test_connector_credential_environment_names_are_bounded_and_explicit() -> None:
    from netsec_control_plane.mcp_config import MCPConnectorDocument

    connector = MCPConnectorDocument(
        server_id="custom-mcp",
        transport="stdio",
        command=("tool",),
        credential_env=("acme_api_key", "OPENAI_API_KEY"),
    )
    assert connector.credential_env == ("ACME_API_KEY", "OPENAI_API_KEY")

    for invalid in (("PATH",), ("bad-name",), tuple(f"KEY_{i}" for i in range(33))):
        try:
            MCPConnectorDocument(
                server_id="custom-mcp",
                transport="stdio",
                command=("tool",),
                credential_env=invalid,
            )
        except ValueError:
            continue
        raise AssertionError(f"credential_env accepted invalid value: {invalid!r}")
