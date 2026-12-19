"""Credential providers: the layer between a key and the tools that need it.

The first implementation attached credentials to a *connector*, so a listed
tool looked usable whenever its server was approved.  Real inventory of the
three shipped connectors shows the true shape is a **service**: Shodan is used
by three tools in ``cve`` *and* four tools in ``osint``, the GitHub token by all
39 ``github-security`` tools plus ``cve``'s ``ghsa_*``, and many tools need no
credential at all because they query public sources (CISA KEV, EPSS, OSV, CWE,
whois, DNS, crt.sh, ...).

So this module owns one registry with three jobs:

1. say which service a tool depends on and whether that dependency is required
   (tool cannot work) or optional (tool works degraded);
2. derive the tool's state from the provider's configuration state, never from
   "the server is approved";
3. recognise providers it has never seen: a new MCP server's tool descriptions
   or schemas that name ``*_API_KEY`` / ``*_TOKEN`` / ``*_SECRET`` become
   auto-detected entries an operator can configure, instead of silently passing
   as available.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from .mcp_secrets import configured_secret_names


@dataclass(frozen=True)
class Provider:
    provider_id: str
    label: str
    purpose: str
    source_url: str = ""
    keys: tuple[str, ...] = ()
    required_keys: tuple[str, ...] = ()
    public: bool = False


PROVIDERS: Mapping[str, Provider] = {
    provider.provider_id: provider
    for provider in (
        Provider("nvd", "NVD", "CVE/CPE 官方数据；无 key 仍可查但限速更严（降级）。",
                 "https://nvd.nist.gov/developers/request-an-api-key",
                 keys=("NVD_API_KEY",), required_keys=()),
        Provider("github", "GitHub", "仓库/组织/工作流/密钥扫描分析（fine-grained 只读 PAT）。",
                 "https://github.com/settings/tokens",
                 keys=("GITHUB_TOKEN",), required_keys=("GITHUB_TOKEN",)),
        Provider("shodan", "Shodan", "主机/服务测绘、CVE 关联的暴露面数据。",
                 "https://account.shodan.io/",
                 keys=("SHODAN_API_KEY",), required_keys=("SHODAN_API_KEY",)),
        Provider("virustotal", "VirusTotal", "域名/IP/文件的信誉与关联分析。",
                 "https://www.virustotal.com/gui/my-apikey",
                 keys=("VT_API_KEY",), required_keys=("VT_API_KEY",)),
        Provider("securitytrails", "SecurityTrails", "历史 DNS、子域与 whois 情报。",
                 "https://securitytrails.com/app/account/credentials",
                 keys=("ST_API_KEY",), required_keys=("ST_API_KEY",)),
        Provider("censys", "Censys", "证书与互联网暴露面检索（API ID + Secret 成对）。",
                 "https://search.censys.io/account/api",
                 keys=("CENSYS_API_ID", "CENSYS_API_SECRET"),
                 required_keys=("CENSYS_API_ID", "CENSYS_API_SECRET")),
        Provider("vulncheck", "VulnCheck", "漏洞情报与 KEV/PURL 关联查询。",
                 "https://vulncheck.com/",
                 keys=("VULNCHECK_API_KEY",),
                 required_keys=("VULNCHECK_API_KEY",)),
        Provider("vulners", "Vulners", "漏洞库检索与关联。",
                 "https://vulners.com/",
                 keys=("VULNERS_API_KEY",),
                 required_keys=("VULNERS_API_KEY",)),
        Provider("attackerkb", "AttackerKB", "漏洞利用情报与评估。",
                 "https://attackerkb.com/",
                 keys=("ATTACKERKB_API_KEY",),
                 required_keys=("ATTACKERKB_API_KEY",)),
        # Public services: no credential, listed so a tool is never "unknown".
        Provider("cisa-kev", "CISA KEV", "已知被利用漏洞目录（公开）。",
                 "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", public=True),
        Provider("epss", "EPSS", "漏洞利用概率评分（公开）。", "https://www.first.org/epss/", public=True),
        Provider("osv", "OSV", "开源包漏洞数据库（公开）。", "https://osv.dev/", public=True),
        Provider("cwe", "CWE", "弱点分类与层级（公开）。", "https://cwe.mitre.org/", public=True),
        Provider("cve-public", "CVE 公开检索", "CIRCL/漏洞库等公开检索源。", "https://cve.circl.lu/", public=True),
        Provider("exploitdb", "Exploit-DB", "公开漏洞利用检索。", "https://www.exploit-db.com/", public=True),
        Provider("local-tooling", "本地工具", "由本机 Kali 工具提供（如 Metasploit/Nuclei），无需外部凭据。",
                 public=True),
        Provider("public-osint", "公开 OSINT 源",
                 "WHOIS/DNS/BGP/GeoIP/crt.sh/Wayback/HackerTarget/M365 等公开源。",
                 "https://crt.sh/", public=True),
    )
}

# Ordered: the first matching rule wins, so put the specific families first.
_TOOL_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = tuple(
    (re.compile(pattern), provider_id, level)
    for pattern, provider_id, level in (
        (r"^shodan_", "shodan", "required"),
        (r"^(vt_|virustotal)", "virustotal", "required"),
        (r"^st_", "securitytrails", "required"),
        (r"^censys_", "censys", "required"),
        (r"^vulncheck_", "vulncheck", "required"),
        (r"^vulners_", "vulners", "required"),
        (r"^attackerkb", "attackerkb", "required"),
        (r"^ghsa_", "github", "required"),
        (r"^github_", "github", "required"),
        (r"^(nvd_|cpe_|cve_by_product|cve_enrich|cve_report|cve_prioritize|cve_trending|cve_compare|cve_to_attack)",
         "nvd", "optional"),
        (r"^(kev_|cisa)", "cisa-kev", "none"),
        (r"^epss_", "epss", "none"),
        (r"^osv_", "osv", "none"),
        (r"^(cwe_|cvss_parse)", "cwe", "none"),
        (r"^(circl_|cve_list_sources|exploit_search)", "cve-public", "none"),
        (r"^(msf_check|nuclei_check)", "local-tooling", "none"),
        # Public OSINT families (no credential): enumerated so that an
        # unrecognised tool is never mistaken for a public source below.
        (
            r"^(dns_|whois_|bgp_|geoip_|crtsh|wayback|hackertarget|m365_|osint_|asn_|reverse_ip)",
            "public-osint",
            "none",
        ),
    )
)

_PROVIDER_KEYWORDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bshodan\b", re.I), "shodan"),
    (re.compile(r"\bvirus\s*total\b|\bvt_", re.I), "virustotal"),
    (re.compile(r"\bsecurity\s*trails\b", re.I), "securitytrails"),
    (re.compile(r"\bcensys\b", re.I), "censys"),
    (re.compile(r"\bvulncheck\b", re.I), "vulncheck"),
    (re.compile(r"\bvulners\b", re.I), "vulners"),
    (re.compile(r"\battacker\s*kb\b", re.I), "attackerkb"),
    (re.compile(r"\bgithub\b|\bghsa\b", re.I), "github"),
    (re.compile(r"\bnvd\b|\bcpe\b", re.I), "nvd"),
)

# ``FOO_API_KEY`` / ``BAR_TOKEN`` / ``BAZ_SECRET`` / ``QUX_API_ID``: the shape a
# tool description uses when it names a credential we have never registered.
_CREDENTIAL_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9]{2,}(?:_API_KEY|_TOKEN|_SECRET|_API_ID|_KEY))\b")
_NEEDS_CREDENTIAL_RE = re.compile(
    r"(requires?|needs?|must (?:provide|set|configure)|authenticat\w+ with)\s+[^.]{0,40}"
    r"(api[_ -]?key|token|credential|secret)",
    re.I,
)


@dataclass(frozen=True)
class ToolCredentialVerdict:
    tool_id: str
    providers: tuple[str, ...]
    required: tuple[str, ...]
    optional: tuple[str, ...]
    missing: tuple[str, ...]
    mode: str  # ready | degraded | blocked | public | unverified
    source: str  # declared | auto_detected | public | unclassified

    def as_dict(self) -> dict[str, object]:
        return {
            "tool_id": self.tool_id,
            "providers": list(self.providers),
            "required_keys": list(self.required),
            "optional_keys": list(self.optional),
            "missing_credentials": list(self.missing),
            "credential_mode": self.mode,
            "credential_source": self.source,
        }


def _configured(path=None) -> set[str]:
    try:
        return set(configured_secret_names(path=path))
    except Exception:  # noqa: BLE001 - a missing file means "nothing configured"
        return set()


def tool_credential_verdict(
    server_id: str,
    tool_name: str,
    description: str = "",
    *,
    configured: Sequence[str] | None = None,
    path=None,
) -> ToolCredentialVerdict:
    """Resolve one tool to its providers and its credential state."""

    tool = str(tool_name or "").strip()
    text = f"{tool} {description or ''}"
    present = set(configured) if configured is not None else _configured(path)

    matches: list[tuple[str, str]] = []
    for pattern, provider_id, level in _TOOL_RULES:
        if pattern.search(tool.lower()):
            matches.append((provider_id, level))
            break
    if not matches:
        for pattern, provider_id in _PROVIDER_KEYWORDS:
            if pattern.search(text):
                provider = PROVIDERS[provider_id]
                matches.append((provider_id, "required" if provider.required_keys else "optional"))
                break

    auto_detected: list[str] = []
    if not matches:
        for token in sorted(set(_CREDENTIAL_TOKEN_RE.findall(text))):
            if token in PROVIDERS:
                continue
            auto_detected.append(token)

    tool_id = f"external_mcp:{server_id}:{tool}"
    if matches:
        provider_id, level = matches[0]
        provider = PROVIDERS[provider_id]
        if provider.public or level == "none":
            return ToolCredentialVerdict(tool_id, (provider_id,), (), (), (), "ready", "public")
        required = tuple(provider.required_keys) if level == "required" else ()
        optional = tuple(key for key in provider.keys if key not in required)
        missing = tuple(key for key in (*required, *optional) if key not in present)
        mode = "blocked" if any(key in missing for key in required) else ("degraded" if missing else "ready")
        return ToolCredentialVerdict(tool_id, (provider_id,), required, optional, missing, mode, "declared")

    if auto_detected:
        # A provider we have never registered: treat a named credential as
        # required for this tool (it cannot run without it) and surface it so an
        # operator can configure it instead of the tool silently passing.
        missing = tuple(key for key in auto_detected if key not in present)
        mode = "blocked" if missing else "ready"
        return ToolCredentialVerdict(tool_id, (), tuple(auto_detected), (), missing, mode, "auto_detected")

    if _NEEDS_CREDENTIAL_RE.search(text):
        # Says it needs a credential but never names one: do not claim ready.
        return ToolCredentialVerdict(tool_id, (), (), (), (), "unverified", "unclassified")

    # Nothing matched and nothing was named.  The previous revision called this
    # a public source and marked it ready - which is how a brand-new MCP server's
    # tools silently looked available.  An unclassified tool is unverified until
    # somebody (the operator, or a future rule) declares what it needs.
    return ToolCredentialVerdict(tool_id, (), (), (), (), "unverified", "unclassified")


def provider_rows(
    *, configured: Sequence[str] | None = None, path=None
) -> tuple[dict[str, object], ...]:
    """Provider list for the console: state, keys, purpose, where to obtain it."""

    present = set(configured) if configured is not None else _configured(path)
    rows: list[dict[str, object]] = []
    for provider in PROVIDERS.values():
        if provider.public:
            continue
        missing_required = [key for key in provider.required_keys if key not in present]
        missing_optional = [key for key in provider.keys if key not in present and key not in provider.required_keys]
        state = "blocked" if missing_required else ("degraded" if missing_optional else "ready")
        rows.append(
            {
                "provider_id": provider.provider_id,
                "label": provider.label,
                "purpose": provider.purpose,
                "source_url": provider.source_url,
                "keys": list(provider.keys),
                "required_keys": list(provider.required_keys),
                "state": state,
                "configured": all(key in present for key in provider.keys),
            }
        )
    return tuple(rows)


def _local_tool_defaults() -> dict[str, dict[str, object]]:
    """Read the local tool defaults from the runtime config (single source).

    ZAP, Metasploit and Burp ship with working local defaults (`netsec-pass` for
    the loopback-only Metasploit RPC, a local ZAP key), so their state starts at
    "ready with the default" rather than "key missing" - and an operator only
    touches them to override.  Those defaults are read-only, so the operator's
    own choices (enable Burp, point ZAP at another port) come from
    ``runtime/config/integrations.json`` and are merged on top.
    """

    try:
        import yaml  # local import keeps module import cheap for callers that never need it

        repo_root = Path(__file__).resolve().parents[3]
        document = yaml.safe_load((repo_root / "configs" / "shared" / "runtime.defaults.yaml").read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - defaults are best-effort context
        return {}
    tools = document.get("integrations") if isinstance(document, dict) else {}
    merged: dict[str, dict[str, object]] = (
        {str(key): dict(value) for key, value in tools.items() if isinstance(value, dict)}
        if isinstance(tools, dict)
        else {}
    )
    try:
        from .local_integrations import load_overrides

        for integration_id, values in load_overrides().items():
            merged[integration_id] = {**merged.get(integration_id, {}), **values}
    except Exception:  # noqa: BLE001 - an unreadable override falls back to the defaults
        pass
    return merged


def local_tool_rows(*, configured: Sequence[str] | None = None) -> tuple[dict[str, object], ...]:
    """Local tools (ZAP / Metasploit / Burp) as provider rows with their defaults."""

    present = set(configured) if configured is not None else _configured()
    defaults = _local_tool_defaults()
    specs = (
        ("metasploit", "Metasploit RPC", "本地 RPC 服务（本机回环）", "MSF_RPC_PASS", "password"),
        ("zap", "ZAP", "本地 ZAP 代理/扫描守护进程", "NETSEC_ZAP_API_KEY", "api_key"),
        ("burp", "Burp", "本地 Burp REST 接口", "NETSEC_BURP_API_KEY", "api_key"),
    )
    rows: list[dict[str, object]] = []
    for tool_id, label, purpose, env_name, default_field in specs:
        config = defaults.get(tool_id) if isinstance(defaults, dict) else None
        config = config if isinstance(config, dict) else {}
        enabled = bool(config.get("enabled", tool_id != "burp"))
        default_secret = str(config.get(default_field) or "").strip()
        address = str(config.get("base_url") or f"{config.get('host', '127.0.0.1')}:{config.get('port', '')}")
        has_secret = env_name in present or bool(default_secret)
        state = "disabled" if not enabled else ("ready" if has_secret else "blocked")
        # Make the state actionable in one sentence: what to do to make it work.
        if not enabled:
            hint = f"；当前未启用：在本页打开开关并填入 {env_name} 后即可调用"
        elif not has_secret and not default_secret:
            hint = f"；已启用但缺少 {env_name}，填入后即可调用"
        elif default_secret and env_name not in present:
            hint = f"；本地默认凭据已就绪（可通过 {env_name} 覆盖）"
        else:
            hint = ""
        rows.append(
            {
                "provider_id": f"local:{tool_id}",
                "label": label,
                "purpose": f"{purpose}；地址 {address}{hint}",
                "source_url": "",
                "keys": [{"name": env_name, "configured": has_secret, "required": not default_secret}],
                "required_keys": [] if default_secret else [env_name],
                "state": state,
                "configured": has_secret,
                "local": True,
                "enabled": enabled,
                "address": address,
                "editable": True,
            }
        )
    return tuple(rows)
