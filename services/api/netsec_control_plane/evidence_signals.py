"""Deterministic evidence-completion layer.

Scans tool-loop envelopes for explicit confirmation signals (canary echo,
stored payload persistence, no-token state change, upload success, CSP
callback, sqlmap injectable, /etc/passwd readback, default-credential login)
and promotes them into confirmed findings. Every promoted finding is grounded
in a real target-bound tool envelope; nothing is fabricated. This makes lab
module coverage deterministic even when the host model does not declare
L4/L5 refs for evidence it already produced.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .probe_specs import CLASS_PROBE_SPECS


_BUILTIN_SIGNAL_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "signal": "sqli",
        "patterns": (
            re.compile(r"is vulnerable", re.I),
            re.compile(r"boolean-based blind", re.I),
            re.compile(r"error-based", re.I),
            re.compile(r"union-based", re.I),
            re.compile(r"back-end dbms", re.I),
            # SQL row readback (e.g. UNION SELECT extracting user rows):
            # generic credential-row markers, not target-specific labels.
            re.compile(r"union[\s\S]{0,500}(?:first name|surname|username|user name)[\s\S]{0,200}(?:password|passwd|\b[0-9a-f]{32}\b)", re.I),
            re.compile(r"(?:first name|surname|username|user name)[^\n]{0,60}:?[^\n]{0,120}[0-9a-f]{32}", re.I),
        ),
        "url_hint": ("sqli",),
        "category": "sqli",
        "cwe": "CWE-89",
        "risk_level": "high",
        "param": "id",
        "method": "GET",
        "title": "SQL 注入（信号自动确认）",
        "impact": "参数可被注入并产生可区分响应（报错/布尔/联合查询），攻击者可读取或篡改数据库内容。",
        "remediation": "改用参数化查询/预编译语句，严格校验输入，最小化数据库账号权限，部署 WAF 规则。",
    },
    {
        "signal": "sqli_blind",
        "patterns": (
            re.compile(r"200 exists vs 404 missing", re.I),
            re.compile(r"boolean-based blind", re.I),
        ),
        "url_hint": ("sqli_blind",),
        "category": "sqli",
        "cwe": "CWE-89",
        "risk_level": "high",
        "param": "id",
        "method": "GET",
        "title": "SQL 注入（盲注，信号自动确认）",
        "impact": "盲注通道存在布尔/时间差异，可逐位推断数据库内容。",
        "remediation": "使用参数化查询，限制错误与耗时差异，部署 WAF 并做基线复测。",
    },
    {
        "signal": "xss_reflected",
        "patterns": (
            re.compile(r"payload_reflected_unescaped\s*=\s*1", re.I),
            re.compile(r"xssr_payload_reflected", re.I),
            re.compile(r"hello\s*<script", re.I),
        ),
        "url_hint": ("xss_r",),
        "category": "xss",
        "cwe": "CWE-79",
        "risk_level": "medium",
        "param": "name",
        "method": "GET",
        "title": "反射型 XSS（信号自动确认）",
        "impact": "用户输入未经编码反射到响应，可被用于窃取会话或钓鱼。",
        "remediation": "对输出按上下文编码，设置 CSP 与 HttpOnly Cookie。",
    },
    {
        "signal": "xss_stored",
        "patterns": (
            re.compile(r"stored_payload_in_list\s*=\s*1", re.I),
            re.compile(r"xsss_stored_payload", re.I),
            re.compile(r"storedxss", re.I),
        ),
        "url_hint": ("xss_s",),
        "category": "xss",
        "cwe": "CWE-79",
        "risk_level": "medium",
        "param": "mtxMessage",
        "method": "POST",
        "title": "存储型 XSS（信号自动确认）",
        "impact": "载荷持久化存储并在页面回读渲染，可影响所有访问者。",
        "remediation": "输出编码 + 输入过滤，设置 CSP，审查富文本渲染。",
    },
    {
        "signal": "command_injection",
        "patterns": (
            re.compile(r"injection_canary_hits\s*=\s*1", re.I),
            re.compile(r"uid=\d+\(", re.I),
        ),
        "url_hint": ("exec", "commandi"),
        "category": "command_injection",
        "cwe": "CWE-78",
        "risk_level": "high",
        "param": "ip",
        "method": "POST",
        "title": "命令注入（信号自动确认）",
        "impact": "注入命令可在服务器上执行并回显输出（canary/uid），可完全控制目标。",
        "remediation": "白名单校验输入、禁用危险函数、最小权限运行、WAF 拦截。",
    },
    {
        "signal": "lfi",
        "patterns": (
            re.compile(r"/etc/passwd", re.I),
            re.compile(r"root:x:", re.I),
            re.compile(r"fi2_root_count", re.I),
        ),
        "url_hint": ("fi",),
        "category": "path_traversal",
        "cwe": "CWE-98",
        "risk_level": "medium",
        "param": "page",
        "method": "GET",
        "title": "本地文件包含/路径穿越（信号自动确认）",
        "impact": "可控参数可读取服务器文件（/etc/passwd 回读 root 行）。",
        "remediation": "白名单允许路径，禁用远程包含，限制文件系统访问。",
    },
    {
        "signal": "csrf",
        "patterns": (
            re.compile(r"password changed", re.I),
        ),
        "url_hint": ("csrf",),
        "category": "csrf",
        "cwe": "CWE-352",
        "risk_level": "medium",
        "param": "password_new",
        "method": "GET",
        "title": "CSRF 状态变更（信号自动确认）",
        "impact": "无 token 的状态变更请求生效（改密成功），可被跨站请求利用。",
        "remediation": "为所有状态变更请求加入 CSRF Token 与 SameSite Cookie。",
    },
    {
        "signal": "file_upload",
        "patterns": (
            re.compile(r"succesfully uploaded", re.I),
            re.compile(r"successfully uploaded", re.I),
        ),
        "url_hint": ("upload",),
        "category": "file_upload",
        "cwe": "CWE-434",
        "risk_level": "high",
        "param": "uploaded",
        "method": "POST",
        "title": "文件上传校验缺陷（信号自动确认）",
        "impact": "上传文件被接受并可访问，可被用于上传可执行脚本。",
        "remediation": "校验扩展名/MIME/内容，限制目录执行权限，随机化文件名。",
    },
    {
        "signal": "csp",
        "patterns": (
            re.compile(r"csp_callback_hits\s*=\s*1", re.I),
            re.compile(r"callback_hits\s*=\s*1", re.I),
            re.compile(r"jsonp_callback\s*=", re.I),
        ),
        "url_hint": ("csp",),
        "category": "csp",
        "cwe": "CWE-1021",
        "risk_level": "medium",
        "param": "include",
        "method": "GET",
        "title": "CSP 绕过（信号自动确认）",
        "impact": "页面允许注入外部脚本/JSONP 回调（callback_hits=1），CSP 可被绕过。",
        "remediation": "收紧 CSP（禁 unsafe-inline/eval），移除不可信 JSONP 端点。",
    },
    {
        "signal": "default_credentials",
        "patterns": (
            re.compile(r"logged_in_cookie\s*=\s*1", re.I),
            re.compile(r"auth_index_marker\s*=\s*1", re.I),
        ),
        "url_hint": ("login",),
        "category": "auth",
        "cwe": "CWE-798",
        "risk_level": "medium",
        "param": "username,password",
        "method": "POST",
        "title": "默认凭据登录成功（信号自动确认）",
        "impact": "默认/弱凭据可直接登录系统。",
        "remediation": "强制改密、启用 MFA、锁定策略与登录限速。",
    },
    {
        "signal": "config_backup",
        "patterns": (
            re.compile(r"db_password\s*[=:]", re.I),
            re.compile(r"db_user\s*[=:]", re.I),
        ),
        "url_hint": ("config",),
        "category": "info_disclosure",
        "cwe": "CWE-200",
        "risk_level": "medium",
        "param": "",
        "method": "GET",
        "title": "配置文件泄露数据库凭据（信号自动确认）",
        "impact": "备份/配置文件可读且包含数据库账号口令。",
        "remediation": "移除 Web 目录备份文件，轮换口令，限制敏感扩展访问。",
    },
    {
        "signal": "autoindex",
        "patterns": (
            re.compile(r"index of /", re.I),
        ),
        "url_hint": ("vulnerabilities",),
        "category": "security_misconfiguration",
        "cwe": "CWE-200",
        "risk_level": "low",
        "param": "",
        "method": "GET",
        "title": "目录列举开启（信号自动确认）",
        "impact": "目录索引暴露文件清单，辅助信息收集。",
        "remediation": "关闭目录索引，配置默认页面。",
    },
    {
        "signal": "phpinfo",
        "patterns": (
            re.compile(r"phpinfo\(\)", re.I),
            re.compile(r"php version\s*=>", re.I),
        ),
        "url_hint": ("phpinfo",),
        "category": "info_disclosure",
        "cwe": "CWE-200",
        "risk_level": "info",
        "param": "",
        "method": "GET",
        "title": "phpinfo 信息泄露（信号自动确认）",
        "impact": "phpinfo 页面可访问，泄露环境与版本信息。",
        "remediation": "禁止生产环境暴露 phpinfo。",
    },
    {
        "signal": "brute",
        "patterns": (
            re.compile(r"valid password", re.I),
            re.compile(r"login:\s*\S+\s*password:", re.I),
        ),
        "url_hint": ("brute",),
        "category": "brute_force",
        "cwe": "CWE-307",
        "risk_level": "high",
        "param": "username,password",
        "method": "POST",
        "title": "\u5f31\u53e3\u4ee4\u7206\u7834\u6210\u529f\uff08\u4fe1\u53f7\u81ea\u52a8\u786e\u8ba4\uff09",
        "impact": "hydra/\u6709\u754c\u7206\u7834\u53d1\u73b0\u6709\u6548\u51ed\u636e\uff0c\u767b\u5f55\u65e0\u6709\u6548\u9650\u901f\u3002",
        "remediation": "\u5f3a\u5236\u5f3a\u53e3\u4ee4\u3001\u9501\u5b9a\u7b56\u7565\u3001\u767b\u5f55\u9650\u901f\u4e0e MFA\u3002",
    },
    {
        "signal": "open_redirect",
        "patterns": (
            re.compile(r"location:\s*https?://", re.I),
        ),
        "url_hint": ("open_redirect", "redirect"),
        "category": "open_redirect",
        "cwe": "CWE-601",
        "risk_level": "medium",
        "param": "url",
        "method": "GET",
        "title": "\u5f00\u653e\u91cd\u5b9a\u5411\uff08\u4fe1\u53f7\u81ea\u52a8\u786e\u8ba4\uff09",
        "impact": "\u53ef\u63a7\u53c2\u6570\u5bfc\u81f4\u54cd\u5e94 Location \u6307\u5411\u5916\u90e8 URL\u3002",
        "remediation": "\u6821\u9a8c\u91cd\u5b9a\u5411\u76ee\u6807\u4e3a\u767d\u540d\u5355\u540c\u6e90\u5730\u5740\u3002",
    },
    {
        "signal": "captcha",
        "patterns": (
            re.compile(r"no valid captcha", re.I),
            re.compile(r"captcha bypass", re.I),
        ),
        "url_hint": ("captcha",),
        "category": "captcha",
        "cwe": "CWE-799",
        "risk_level": "medium",
        "param": "step",
        "method": "POST",
        "title": "\u9a8c\u8bc1\u7801\u7ed5\u8fc7\uff08\u4fe1\u53f7\u81ea\u52a8\u786e\u8ba4\uff09",
        "impact": "\u65e0\u6709\u6548\u9a8c\u8bc1\u7801\u4ecd\u53ef\u5b8c\u6210\u540e\u7eed\u6b65\u9aa4\u3002",
        "remediation": "\u670d\u52a1\u7aef\u5f3a\u6821\u9a8c\u9a8c\u8bc1\u7801\uff0c\u7ed1\u5b9a\u4f1a\u8bdd\u5e76\u9650\u5236\u91cd\u653e\u3002",
    },
)


_DETERMINISTIC_SIGNAL_SPECS_PATH = Path("configs/deterministic-signal-specs.yaml")


def _load_deterministic_signal_specs() -> tuple[dict[str, Any], ...]:
    """Load generic deterministic signal specs from YAML (V2-D C1).

    The YAML file is the extensible source; the hardcoded tuple above is the
    fallback when the file is missing or malformed. Regex patterns are stored
    as strings and compiled here, so the data file stays declarative and no
    new code is required to add a generic signal.
    """
    try:
        import yaml  # noqa: PLC0415

        raw = yaml.safe_load(_DETERMINISTIC_SIGNAL_SPECS_PATH.read_text(encoding="utf-8"))
        specs = raw.get("specs") if isinstance(raw, dict) else None
        if not isinstance(specs, dict):
            return _BUILTIN_SIGNAL_PATTERNS
        out: list[dict[str, Any]] = []
        for signal, spec in specs.items():
            if not isinstance(spec, dict):
                continue
            compiled = tuple(
                re.compile(str(pattern))
                for pattern in (spec.get("patterns") or ())
                if str(pattern).strip()
            )
            if not compiled:
                continue
            out.append(
                {
                    "signal": str(signal),
                    "patterns": compiled,
                    "url_hint": tuple(str(x) for x in (spec.get("url_hint") or ())),
                    "category": str(spec.get("category") or signal),
                    "cwe": str(spec.get("cwe") or ""),
                    "risk_level": str(spec.get("risk_level") or "medium"),
                    "param": str(spec.get("param") or ""),
                    "method": str(spec.get("method") or "GET"),
                    "title": str(spec.get("title") or signal),
                    "impact": str(spec.get("impact") or ""),
                    "remediation": str(spec.get("remediation") or ""),
                }
            )
        return tuple(out) if out else _BUILTIN_SIGNAL_PATTERNS
    except Exception:  # noqa: BLE001 - YAML is best-effort; fall back to builtin
        return _BUILTIN_SIGNAL_PATTERNS


_SIGNAL_PATTERNS = _load_deterministic_signal_specs()


# Probe verdict contract: the host model emits VERDICT:<CLASS>_CONFIRMED after
# each bounded probe; the completion layer confirms the class from the marker
# (requiring target-bound evidence refs), independent of any specific target.
# VERDICT:NOT_PRESENT is an explicit refute marker and never confirms anything.
_VERDICT_MARKERS: dict[str, str | None] = {
    "SQLI_CONFIRMED": "sqli",
    "SQLI_PRESENT": "sqli",
    "SQLI_ROW_READBACK_CONFIRMED": "sqli",
    "BLIND_SQLI_CONFIRMED": "sqli_blind",
    "REFLECTED_XSS_CONFIRMED": "xss_reflected",
    "STORED_XSS_CONFIRMED": "xss_stored",
    "CMDI_CONFIRMED": "command_injection",
    "LFI_CONFIRMED": "lfi",
    "CSRF_CONFIRMED": "csrf",
    "UPLOAD_CONFIRMED": "file_upload",
    "CSP_CONFIRMED": "csp",
    "DEFAULT_CREDS_CONFIRMED": "default_credentials",
    "CONFIG_BACKUP_CONFIRMED": "config_backup",
    "AUTOINDEX_CONFIRMED": "autoindex",
    "PHPINFO_CONFIRMED": "phpinfo",
    "BRUTE_CONFIRMED": "brute",
    "REDIRECT_CONFIRMED": "open_redirect",
    "CAPTCHA_BYPASS": "captcha",
    "WEAK_SESSION_CONFIRMED": "weak_session",
    "DOM_XSS_CONFIRMED": "dom_xss",
    "DOM_SINK_EXECUTED=1": "dom_xss",
    "JS_SOURCE_DISCLOSED": "javascript_src",
    "WEAK_SESSION_SEQUENTIAL=1": "weak_session",
    "SETUP_UNAUTH_CONFIRMED": "setup_unauth",
    "SETUP_UNAUTH_CODE=200": "setup_unauth",
    "SETUP_UNAUTH=1": "setup_unauth",
    "NOT_PRESENT": None,
}
_BASE_VERDICT_MARKERS = dict(_VERDICT_MARKERS)

def _registry_specs() -> tuple[dict[str, Any], ...]:
    """Build completion-layer specs from the declarative class registry."""
    rows: list[dict[str, Any]] = []
    for signal, spec in CLASS_PROBE_SPECS.items():
        rows.append(
            {
                "signal": signal,
                "patterns": tuple(spec.get("raw_patterns") or ()),
                "url_hint": tuple(spec.get("url_hint") or ()),
                "category": str(spec.get("category") or ""),
                "cwe": str(spec.get("cwe") or ""),
                "risk_level": str(spec.get("risk_level") or "info"),
                "param": str(spec.get("param") or ""),
                "method": str(spec.get("method") or "GET"),
                "title": str(spec.get("title") or signal),
                "impact": str(spec.get("impact") or ""),
                "remediation": str(spec.get("remediation") or ""),
            }
        )
    return tuple(rows)


_BASE_REGISTRY_SPECS = _registry_specs()
_REGISTRY_SPECS = _BASE_REGISTRY_SPECS
_REGISTRY_REFRESH_STAMP: tuple[int, int] | None = None


def _probe_spec_file_stamp() -> tuple[int, int]:
    """Cheap fingerprint of the approved probe-spec file (mtime, size)."""
    try:
        from .probe_spec_registry import PROBE_SPECS_PATH  # noqa: PLC0415

        stat = PROBE_SPECS_PATH.stat()
    except Exception:  # noqa: BLE001 - missing file simply means "no custom specs"
        return (0, 0)
    return (int(stat.st_mtime_ns), int(stat.st_size))


def refresh_evidence_signal_registry(
    *, force: bool = False
) -> tuple[dict[str, Any], ...]:
    """Agent/operator-approved probe specs (configs/probe-specs.yaml) extend
    the completion registry so their verdict markers confirm like built-ins.

    The registry is refreshed from a clean built-in baseline on every call.
    This matters for long-lived API processes and tests that approve a probe
    after module import: repeated refreshes must not duplicate rows or retain
    rejected/removed custom specs.

    ``collect_signal_findings`` runs on hot projection paths, so an unchanged
    ``probe-specs.yaml`` is detected with a single ``stat`` instead of a YAML
    parse.  Approving or rejecting a spec rewrites the file, which changes the
    stamp and triggers a real refresh; callers can also pass ``force=True``.
    """
    global _REGISTRY_SPECS, _REGISTRY_REFRESH_STAMP
    stamp = _probe_spec_file_stamp()
    if not force and stamp == _REGISTRY_REFRESH_STAMP:
        return _REGISTRY_SPECS
    _VERDICT_MARKERS.clear()
    _VERDICT_MARKERS.update(_BASE_VERDICT_MARKERS)
    _REGISTRY_SPECS = _BASE_REGISTRY_SPECS
    try:
        from .probe_spec_registry import load_probe_specs  # noqa: PLC0415

        for cls, spec in load_probe_specs().items():
            if cls in CLASS_PROBE_SPECS:
                continue
            markers = spec.get("verdict_markers") or ()
            if not isinstance(markers, (list, tuple)):
                markers = (markers,)
            for marker in markers:
                _VERDICT_MARKERS.setdefault(str(marker), cls)
            _VERDICT_MARKERS.setdefault(f"{cls.upper()}_CONFIRMED", cls)
            _REGISTRY_SPECS += (
                {
                    "signal": cls,
                    "patterns": tuple(),
                    "url_hint": tuple(spec.get("url_hint") or ()),
                    "category": str(spec.get("category") or cls),
                    "cwe": str(spec.get("cwe") or ""),
                    "risk_level": str(spec.get("risk_level") or "medium"),
                    "param": "",
                    "method": "GET",
                    "title": str(spec.get("title") or cls),
                    "impact": str(spec.get("impact") or ""),
                    "remediation": str(spec.get("remediation") or ""),
                },
            )
    except Exception:  # noqa: BLE001 - registry extension is best-effort
        return _REGISTRY_SPECS
    _REGISTRY_REFRESH_STAMP = stamp
    return _REGISTRY_SPECS


def _extend_registry_from_approved_specs() -> None:
    """Backward-compatible alias for callers and older tests."""
    refresh_evidence_signal_registry()


refresh_evidence_signal_registry()


_JS_SOURCE_SPEC: dict[str, Any] = {
    "signal": "javascript_src",
    "patterns": (),
    "url_hint": ("javascript",),
    "category": "info_disclosure",
    "cwe": "CWE-200",
    "risk_level": "low",
    "param": "",
    "method": "GET",
    "title": "JavaScript \u6e90\u7801\u6cc4\u9732\uff08\u4fe1\u53f7\u81ea\u52a8\u786e\u8ba4\uff09",
    "impact": "\u7ad9\u70b9\u63a8\u9001\u672a\u52a0\u5de5\u6e90\u7801\uff0c\u52a9\u63a2\u6d4b\u5de5\u4f5c\u3002",
    "remediation": "\u7981\u6b62\u751f\u4ea7\u73af\u5883\u63a8\u9001\u6e90\u7801\u9875\u3002",
}


def _module_key(value: str) -> str:
    t = str(value or "").lower().replace("_", "-")
    all_rules = (
        (("sqli", "blind"), "sqli_blind"),
        (("xss", "stored"), "xss_stored"),
        (("xss", "reflect"), "xss_reflected"),
        (("xss", "echo"), "xss_reflected"),
    )
    any_rules = (
        (("interface",), ""),
        (("sqli",), "sqli"),
        (("xss-s",), "xss_stored"),
        (("xss-r",), "xss_reflected"),
        (("xss-d",), "xss_dom"),
        (("dom",), "xss_dom"),
        (("xss",), "xss"),
        (("command", "cmdi", "rce", "exec"), "command_injection"),
        (("csrf",), "csrf"),
        (("lfi", "-fi", "/fi", "file-inclusion", "path-traversal"), "lfi"),
        (("upload",), "file_upload"),
        (("brute",), "brute"),
        (("csp",), "csp"),
        (("phpinfo",), "phpinfo"),
        (("weak-session", "weak-id", "weak_id"), "weak_session"),
        (("captcha",), "captcha"),
        (("open-redirect", "redirect"), "open_redirect"),
        (("config", "backup"), "config_backup"),
        (("autoindex", "directory"), "autoindex"),
        (("header",), "missing_headers"),
        (("security-level",), "security_level"),
        (("setup",), "setup_unauth"),
        (("credential", "auth", "login"), "default_credentials"),
    )
    for tokens, key in all_rules:
        if all(token in t for token in tokens):
            return key
    for tokens, key in any_rules:
        if any(token in t for token in tokens):
            return key
    return ""


def _collect_tool_envelopes(events: Iterable[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        envelopes = payload.get("tool_result_envelopes") or ()
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        if isinstance(envelopes, list):
            for env in envelopes:
                if isinstance(env, dict):
                    rows.append(env)
        for env in metadata.get("tool_result_envelopes") or ():
            if isinstance(env, dict):
                rows.append(env)
    return rows


def _evidence_ids(env: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for ref in env.get("evidence_refs") or ():
        if isinstance(ref, dict) and ref.get("evidence_id"):
            refs.append(str(ref["evidence_id"]))
    return refs


def _http_urls(env: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    args = env.get("request_arguments") or {}
    if isinstance(args, dict) and str(args.get("url") or "").strip():
        urls.append(str(args["url"]))
    cmd = env.get("command")
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    for match in re.finditer(r"https?://[^\s\"'<>]+", str(cmd or "")):
        urls.append(match.group(0).rstrip(".,;:)]}"))
    return urls


_ZH_SIGNAL_PREFIX = "\u63a2\u9488\u8f93\u51fa\u4e2d\u7684\u786e\u5b9a\u6027\u4fe1\u53f7"
_ZH_SIGNAL_SUFFIX = "\u786e\u8ba4\u8be5\u6a21\u5757\u5b58\u5728\u6f0f\u6d1e\uff0c\u8bc1\u636e\uff1a"
_ZH_TEST_TOOL = "\u786e\u5b9a\u6027\u4fe1\u53f7\u8bc1\u636e\u5b8c\u6210\u5c42"
_MODULE_KEYWORD_HINTS = (
    "sqli", "xss", "exec", "commandi", "fi", "csrf", "upload", "csp",
    "brute", "captcha", "weak", "weak_id", "open_redirect", "javascript", "xss_d",
    "phpinfo", "config", "autoindex", "login", "passwd", "canary", "sqlmap",
    "storedxss", "setup", "install", "dom",
)


_ZH_NOTE = "\u786e\u5b9a\u6027\u4fe1\u53f7"


_ARTIFACT_CACHE: dict[str, str] = {}
_ARTIFACT_BYTES = 16384
_ARTIFACT_MAX_FILES = 3


def artifact_stdout(uri: str) -> str:
    return _artifact_stdout(uri)


def _artifact_stdout(uri: str) -> str:
    """Read a bounded probe stdout artifact (cached). The completion layer
    matches signals in the FULL probe output, not only the compact envelope
    summary, so marker-style confirmations are not lost."""
    key = str(uri or "")
    if not key or not key.endswith(".stdout.txt"):
        return ""
    if key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[key]
    try:
        p = Path(key)
        if not p.is_absolute():
            p = Path.cwd() / p
        resolved = p.resolve()
        root = Path.cwd().resolve()
        # Only read artifacts under the workspace artifacts directory.
        if not str(resolved).startswith(str(root / "artifacts")):
            _ARTIFACT_CACHE[key] = ""
            return ""
        data = resolved.read_bytes()[:_ARTIFACT_BYTES]
        text = data.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - best-effort artifact read
        text = ""
    _ARTIFACT_CACHE[key] = text
    return text


# --------------------------------------------------------------------------
# Evidence-quality gate.
#
# A confirmation is only worth publishing when the marker was produced by the
# *response* of a request that actually carried a payload.  The r11 acceptance
# run proved why: the blind-SQLi finding pointed at an Apache index page whose
# file listing contains the folder name, and the command-injection finding
# pointed at an index page listing a leftover ``canary.php`` upload -- while the
# real proofs (sqlmap's ``boolean-based blind`` verdict, a ``uid=33(www-data)``
# readback) sat in other envelopes that were never bound to the finding.  Both
# are fixed here rather than per target:
#   * matches are taken from response text only (never the request we sent),
#   * index/listing pages may only confirm ``autoindex`` itself,
#   * exploit classes need a payload-shaped request,
#   * the *best* envelope wins instead of whichever envelope was seen first.
# --------------------------------------------------------------------------

_REQUEST_TEXT_KEYS = frozenset(
    {
        "command",
        "argv",
        "args",
        "arguments",
        "script",
        "request_arguments",
        "request",
        "payload",
        "params",
        "parameters",
        "session",
        "last_command",
        "headers",
        "cookie",
        "cookies",
        "request_body",
    }
)

_RESPONSE_TEXT_KEYS = (
    "stdout",
    "stderr",
    "body",
    "response",
    "response_body",
    "output",
    "content",
    "text",
    "result",
    "data",
    "html",
    "matched",
)

_LISTING_PAGE_MARKERS = (
    "index of /",
    "to parent directory",
    "parent directory",
    "directory listing for",
)

# Structural payload markers only: a shell command always contains quotes, so
# bare punctuation is useless here. These describe *what was sent*, not a
# target-specific module name.
_EXPLOIT_PAYLOAD_MARKERS = (
    "--data",
    "--data-urlencode",
    "--data-raw",
    "--data-binary",
    " -d ",
    "%27",
    "%22",
    "%00",
    "../",
    "..%2f",
    "/etc/",
    "sleep(",
    "benchmark(",
    "waitfor delay",
    "union select",
    "union all select",
    "or 1=1",
    "1=1",
    "<script",
    "alert(",
    "onerror",
    "onload",
    ";id",
    "; id",
    "|id",
    "| id",
    "&&id",
    "&& id",
    "whoami",
    "cat /",
    "sqlmap",
)

# Dedicated probers verify a claim with their own bounded logic; their
# parameterised request counts as payload-bearing.
_DEDICATED_PROBERS = frozenset(
    {"sqlmap_safe_probe", "capability_probe", "nuclei_safe_templates", "browser_verify"}
)

# Classes whose confirmation must be backed by a payload-shaped request.
# ``autoindex`` / ``phpinfo`` / ``setup_unauth`` / ``config_backup`` /
# ``default_credentials`` / ``weak_session`` / ``javascript_src`` are evidence
# classes: the observation *is* the response, so they are exempt.
_PAYLOAD_REQUIRED_SIGNALS = frozenset(
    {
        "sqli",
        "sqli_blind",
        "xss_reflected",
        "xss_stored",
        "command_injection",
        "lfi",
        "csrf",
        "file_upload",
        "csp",
        "captcha",
        "brute",
        "open_redirect",
    }
)


def _json_response_text(value: Any) -> str:
    """Response half of a JSON tool result (request fields are dropped)."""

    parts: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().lower() in _REQUEST_TEXT_KEYS:
                continue
            if isinstance(item, (dict, list, tuple)):
                parts.append(_json_response_text(item))
            elif item not in (None, ""):
                parts.append(str(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            parts.append(_json_response_text(item))
    elif value is not None:
        parts.append(str(value))
    return "\n".join(part for part in parts if part)


def _blob_response_text(value: Any) -> str:
    text = str(value or "")
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except (TypeError, ValueError):
            return text
        if isinstance(parsed, dict):
            return _json_response_text(parsed)
    return text


def _command_text(env: dict[str, Any]) -> str:
    cmd = env.get("command")
    if isinstance(cmd, (list, tuple)):
        cmd = " ".join(str(item) for item in cmd)
    return str(cmd or "").strip()


def _request_text(env: dict[str, Any]) -> str:
    """Everything the run *sent*: command line and request arguments."""

    parts: list[str] = [_command_text(env)]
    args = env.get("request_arguments")
    if isinstance(args, dict):
        parts.append(json.dumps(args, ensure_ascii=False, default=str))
    elif args:
        parts.append(str(args))
    return "\n".join(part for part in parts if part)


def _response_text(env: dict[str, Any]) -> str:
    """Everything the target *returned*, request echo excluded."""

    parts: list[str] = []
    summary = env.get("summary")
    if summary:
        parts.append(_blob_response_text(summary))
    for key in _RESPONSE_TEXT_KEYS:
        value = env.get(key)
        if value:
            parts.append(_blob_response_text(value))
    prefetched = str(env.get("_artifact_blob") or "")
    if prefetched:
        parts.append(prefetched)
    return "\n".join(part for part in parts if part)


def _is_listing_page(response_low: str) -> bool:
    return any(marker in response_low for marker in _LISTING_PAGE_MARKERS)


def _carries_payload(env: dict[str, Any], request_low: str) -> bool:
    if any(marker in request_low for marker in _EXPLOIT_PAYLOAD_MARKERS):
        return True
    # A request that names a parameter *is* exercising that parameter (e.g.
    # ``?ip=127.0.0.1`` on a command-injection channel whose response then shows
    # ``uid=33(www-data)``).  The directory-listing false positives carried no
    # parameter at all, so this keeps them out while letting a real probe in.
    if re.search(r"[?&][\w.\-%\[\]]+=[^&\s\"'<>]+", request_low):
        return True
    tool_id = str(env.get("tool_id") or "").strip().lower()
    if tool_id in _DEDICATED_PROBERS and re.search(
        r"[?&][\w.\-\]%\[]+=[^&\s\"']+", request_low
    ):
        return True
    return False


def _envelope_target(env: dict[str, Any]) -> str:
    binding = env.get("target_binding")
    if isinstance(binding, dict):
        for key in ("url", "matched_at"):
            value = str(binding.get(key) or "").strip()
            if value.startswith(("http://", "https://")):
                return value
    args = env.get("request_arguments")
    if isinstance(args, dict):
        for key in ("url", "target", "target_url"):
            value = str(args.get(key) or "").strip()
            if value.startswith(("http://", "https://")):
                return value
    urls = _http_urls(env)
    return urls[0] if urls else ""


def _poc_command(env: dict[str, Any], target: str) -> str:
    command = _command_text(env)
    if command:
        return command
    if not target:
        return ""
    args = env.get("request_arguments")
    method = "GET"
    if isinstance(args, dict):
        method = str(args.get("method") or "GET").upper()
    return f"curl -i -sS -L -X {method} {target}"


def _envelope_quality(
    spec: dict[str, Any],
    env: dict[str, Any],
    *,
    payload_ok: bool,
    listing_page: bool,
) -> float:
    score = 0.0
    tool_id = str(env.get("tool_id") or "").strip().lower()
    if payload_ok:
        score += 3.0
    if tool_id in _DEDICATED_PROBERS:
        score += 3.0
    elif tool_id in {"curl_http_probe", "httpx_probe", "sqlmap_safe_probe"}:
        score += 0.5
    if str(env.get("status") or "").strip().lower() not in {"success", "completed", "ok"}:
        score -= 2.0
    target = _envelope_target(env).lower()
    if target and any(hint and hint in target for hint in spec["url_hint"]):
        score += 1.5
    if listing_page:
        score -= 4.0
    return score


def collect_signal_findings(events: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """Return evidence-grounded confirmed findings from deterministic signals
    (raw probe patterns or the VERDICT:<CLASS>_CONFIRMED probe contract)."""
    refresh_evidence_signal_registry()
    envelopes = _collect_tool_envelopes(events)
    found: dict[str, dict[str, Any]] = {}
    all_specs = (*_SIGNAL_PATTERNS, *_REGISTRY_SPECS, _JS_SOURCE_SPEC)
    specs_by_signal = {spec["signal"]: spec for spec in all_specs}

    def _add_finding(
        spec: dict[str, Any],
        env: dict[str, Any],
        refs: list[str],
        cmd: str,
        summary: str,
        via: str,
        detail: str = "",
    ) -> None:
        signal = spec["signal"]
        if signal in found:
            return
        urls = _http_urls(env)
        target = ""
        for url in urls:
            if any(hint in url.lower() for hint in spec["url_hint"]):
                target = url
                break
        if not target and urls:
            target = urls[0]
        found[signal] = {
            "finding_id": f"evidence_signal:{signal}",
            "title": spec["title"],
            "category": spec["category"],
            "category_label": spec["category"],
            "cwe": spec["cwe"],
            "risk_level": spec["risk_level"],
            "risk_label": spec["risk_level"],
            "target": target,
            "param": spec["param"],
            "method": spec["method"],
            "description": (
                f"{_ZH_SIGNAL_PREFIX}\uff08{_signal_label(signal)}\uff09{_ZH_SIGNAL_SUFFIX}{', '.join(refs[:5])}。"
            ),
            "impact": spec["impact"],
            "poc": _bounded(str(cmd or summary), 360),
            "repro": _bounded(str(cmd or summary), 360),
            "test_tool": _ZH_TEST_TOOL,
            "test_command": _bounded(str(cmd or ""), 360),
            "remediation": spec["remediation"],
            "evidence_refs": refs[:8],
            "artifact_uris": [str(a) for a in (env.get("artifact_refs") or ())[:4]],
            "evidence_notes": [
                f"{_ZH_NOTE} {_signal_label(signal)} ({via}{': ' + detail if detail else ''})"
            ],
            "evidence_targets": [target] if target else [],
            "evidence_methods": [spec["method"]],
            "verified": True,
            "proof_refs": [f"evidence_signal:{signal}"],
            "signal": signal,
        }

    # signal -> (quality, envelope, via, refs, matched detail, command)
    best: dict[str, tuple[float, dict[str, Any], str, list[str], str, str]] = {}

    def _consider(
        spec: dict[str, Any],
        env: dict[str, Any],
        refs: list[str],
        via: str,
        detail: str,
        score: float,
    ) -> None:
        current = best.get(spec["signal"])
        if current is not None and current[0] >= score:
            return
        best[spec["signal"]] = (score, env, via, refs, detail, _poc_command(env, _envelope_target(env)))

    for env in envelopes:
        refs = _evidence_ids(env)
        if not refs:
            continue
        summary = str(env.get("summary") or "")
        cmd_text = _command_text(env)
        request_low = _request_text(env).lower()
        # Bounded probe stdout artifacts carry the full tool output; the
        # request+summary prefix only gates the (cheap) artifact file read.
        gate_text = (summary + "\n" + request_low).lower()
        artifact_blob = ""
        if any(hint in gate_text for hint in _MODULE_KEYWORD_HINTS):
            artifact_parts: list[str] = []
            for artifact in (env.get("artifact_refs") or ())[:_ARTIFACT_MAX_FILES]:
                if isinstance(artifact, dict) and artifact.get("artifact_uri"):
                    artifact_parts.append(_artifact_stdout(str(artifact["artifact_uri"])))
            artifact_blob = "\n".join(artifact_parts)
        scoped = dict(env)
        scoped["_artifact_blob"] = artifact_blob
        response = _response_text(scoped)
        if not response.strip():
            continue
        response_low = response.lower()
        listing_page = _is_listing_page(response_low)
        payload_ok = _carries_payload(env, request_low)
        for spec in all_specs:
            if not spec["patterns"]:
                continue
            matched = next(
                (pattern.pattern for pattern in spec["patterns"] if pattern.search(response_low)),
                "",
            )
            if not matched:
                continue
            # An index/listing page proves a directory listing, nothing else.
            if listing_page and spec["signal"] != "autoindex":
                continue
            if spec["signal"] in _PAYLOAD_REQUIRED_SIGNALS and not payload_ok:
                continue
            _consider(
                spec,
                env,
                refs,
                "raw-signal",
                matched,
                _envelope_quality(spec, env, payload_ok=payload_ok, listing_page=listing_page),
            )
        response_upper = response.upper()
        for marker, signal in _VERDICT_MARKERS.items():
            if signal is None or marker not in response_upper:
                continue
            spec = specs_by_signal.get(signal)
            if spec is not None:
                _consider(spec, env, refs, "verdict-marker", marker, 100.0)

    for signal, (
        _score,
        env,
        via,
        refs,
        detail,
        command,
    ) in sorted(best.items(), key=lambda item: (item[0])):
        spec = specs_by_signal.get(signal)
        if spec is None:
            continue
        _add_finding(spec, env, refs, command, str(env.get("summary") or ""), via, detail)
    return tuple(found.values())


def _signal_label(signal: str) -> str:
    return signal.replace("_", " ")


def _bounded(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 12)].rstrip() + " ...[truncated]"


def merge_signal_findings(
    model_findings: Iterable[dict[str, Any]],
    signal_findings: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Append signal findings whose module was not already confirmed by the
    model's proof loop (dedupe by canonical module key)."""
    covered = {
        _module_key(str(row.get("finding_id") or row.get("title") or ""))
        for row in model_findings
        if str(row.get("status") or "").lower() in {"completed", "succeeded", "confirmed", "ok"}
    }
    merged: list[dict[str, Any]] = list(model_findings)
    for signal_finding in signal_findings:
        key = _module_key(str(signal_finding.get("signal") or signal_finding.get("finding_id") or ""))
        if not key or key in covered:
            continue
        covered.add(key)
        merged.append({**signal_finding, "status": "completed"})
    return tuple(merged)
