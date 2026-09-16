# -*- coding: utf-8 -*-
"""The three bounded capability probes the system runs itself.

These are the only checks the control plane executes on its own, and each one
is chosen because the *probe decides the verdict from protocol behaviour*, not
from a target's wording:

* ``weak_session``  - are consecutively issued session identifiers predictable?
* ``dom_xss``       - does a payload written through hash/query actually run?
* ``setup_unauth``  - is an install/reset page reachable without authentication?

Everything else is the Agent's job (hypothesis -> tool -> evidence -> Evidence
Judge).  There is deliberately no table of per-class response patterns here:
such a table cannot generalise and it can confirm findings on its own.

Candidates come from the run's own observations, chosen by **structure** (see
``capability_probe_executor._structural_probe_candidates``): an endpoint that
issued a cookie, an observed page, or a page whose fetched text contains a DOM
sink pattern.  Path names decide nothing (design review 09 P1/P4).
"""
from __future__ import annotations

from typing import Any

CLASS_PROBE_SPECS: dict[str, dict[str, Any]] = {
    "weak_session": {
        "category": "weak_session",
        "cwe": "CWE-331",
        "risk_level": "low",
        "param": "",
        "method": "GET",
        "title": "弱会话识别码",
        "impact": "会话识别码可预测，可被用于会话固定/劫持。",
        "remediation": "使用强随机会话 ID 与安全 Cookie 标志。",
        "verdict_markers": ("WEAK_SESSION_CONFIRMED", "WEAK_SESSION_SEQUENTIAL=1"),
    },
    "dom_xss": {
        "category": "xss",
        "cwe": "CWE-79",
        "risk_level": "medium",
        "param": "default",
        "method": "GET",
        "title": "DOM XSS",
        "impact": "可控输入写入 DOM sink 并在浏览器执行，影响浏览器端安全。",
        "remediation": "对输出按上下文编码，设置 CSP。",
        "verdict_markers": ("DOM_XSS_CONFIRMED", "DOM_SINK_EXECUTED=1"),
    },
    "setup_unauth": {
        "category": "access_control",
        "cwe": "CWE-306",
        "risk_level": "low",
        "param": "",
        "method": "GET",
        "title": "安装/配置页未认证可达",
        "impact": "安装/重置类页面未认证可访问，可能允许重置数据库或泄露配置。",
        "remediation": "对安装/配置页面强制认证，生产环境移除或禁用。",
        "verdict_markers": ("SETUP_UNAUTH_CONFIRMED", "SETUP_UNAUTH_CODE=200", "SETUP_UNAUTH=1"),
    },
}
