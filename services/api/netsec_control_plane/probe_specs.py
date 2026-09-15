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

``url_classify`` lists *classification tokens* only: they decide whether an
already-observed URL belongs to the class.  They never generate URLs.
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
        "probe_template": (
            "对弱会话类渠道：用已认证会话连续获取/生成至少 5 个会话标识（登录循环或页面生成函数），"
            "比较是否顺序/可预测。结论写进 channel_verdicts 并附 evidence_refs（ID 序列 + 探测命令）；"
            "判定由证据裁判做，不要只给一句结论。"
        ),
        "verdict_markers": ("WEAK_SESSION_CONFIRMED", "WEAK_SESSION_SEQUENTIAL=1"),
        "url_classify": ("weak", "session"),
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
        "probe_template": (
            "对 DOM XSS 类渠道：拉取页面提取 DOM sink 参数（location.hash/query 写入 innerHTML/"
            "document.write 等），用 browser_verify 以 hash/query 注入载荷并检测执行（对话框或 DOM 突变）；"
            "先确认浏览器携带有效认证会话（curl -b cookie-jar 访问受保护页面应返回 200/非登录跳转），无效则先完成登录再执行；"
            "把执行证据（载荷、DOM 变化/对话框记录）写进 evidence_refs 与 channel_verdicts。"
        ),
        "verdict_markers": ("DOM_XSS_CONFIRMED", "DOM_SINK_EXECUTED=1"),
        # "dom" is a generic DOM-sink marker; the xss-d/dom-xss spellings come
        # from the generic class vocabulary, not from one product's layout.
        "url_classify": ("dom-xss", "dom_xss", "xss_d", "xss-d"),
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
        "probe_template": (
            "对 setup/install 类渠道：未认证 GET 请求目标页面，若返回 200 且响应含安装/重置表单，"
            "把请求与响应摘要写入 evidence_refs 与 channel_verdicts；非 200 或已认证跳转则记为 refuted。"
        ),
        "verdict_markers": ("SETUP_UNAUTH_CONFIRMED", "SETUP_UNAUTH_CODE=200", "SETUP_UNAUTH=1"),
        "url_classify": ("setup", "install"),
    },
}
