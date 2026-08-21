"""Declarative vulnerability-class capability specs.

Each class is one data entry: probe template (rendered into the agent
guidance), verdict markers, raw signal patterns, category/CWE/risk and
evidence requirements. Adding a new class should be one spec entry, not core
logic. This is the first step toward a pluggable capability-adapter framework
(Phase R): later these specs move to YAML/plugins and can also drive a
system-side probe executor.
"""
from __future__ import annotations

import re
from typing import Any

CLASS_PROBE_SPECS: dict[str, dict[str, Any]] = {
    "weak_session": {
        "category": "weak_session",
        "cwe": "CWE-331",
        "risk_level": "low",
        "param": "",
        "method": "GET",
        "title": "弱会话识别码（信号自动确认）",
        "impact": "会话识别码可预测，可被用于会话固定/劫持。",
        "remediation": "使用强随机会话 ID 与安全 Cookie 标志。",
        "probe_template": (
            "对 weak-session 类渠道：用已认证会话连续获取/生成至少 5 个会话标识"
            "（登录循环或页面生成函数），比较是否顺序/可预测；"
            "若序列单调递增或可预测，输出 VERDICT:WEAK_SESSION_CONFIRMED 并把 ID 序列写入输出；"
            "否则输出 VERDICT:NOT_PRESENT 并附探测命令。"
        ),
        "verdict_markers": ("WEAK_SESSION_CONFIRMED", "WEAK_SESSION_SEQUENTIAL=1"),
        "raw_patterns": (
            re.compile(r"session.{0,28}(sequential|predictable|monotonic|increment)", re.I),
        ),
        "url_hint": ("weak",),
    },
    "dom_xss": {
        "category": "xss",
        "cwe": "CWE-79",
        "risk_level": "medium",
        "param": "default",
        "method": "GET",
        "title": "DOM XSS（信号自动确认）",
        "impact": "可控输入写入 DOM sink 并在浏览器执行，影响浏览器端安全。",
        "remediation": "对输出按上下文编码，设置 CSP。",
        "probe_template": (
            "对 DOM XSS 类渠道：拉取页面提取 DOM sink 参数（location.hash/query 写入 innerHTML/"
            "document.write 等），用 browser_verify 以 hash/query 注入载荷并检测执行（对话框或 DOM 突变）；"
            "先确认浏览器携带有效认证会话（curl -b cookie-jar 访问受保护页面应返回 200/非登录跳转），无效则先完成登录再执行；"
            "执行成功输出 VERDICT:DOM_XSS_CONFIRMED，否则 VERDICT:NOT_PRESENT 并附命令。"
        ),
        "verdict_markers": ("DOM_XSS_CONFIRMED", "DOM_SINK_EXECUTED=1"),
        "raw_patterns": (
            re.compile(r"(dom.{0,18}sink|sink.{0,18}dom).{0,48}execut", re.I),
        ),
        "url_hint": ("javascript",),
    },
    "setup_unauth": {
        "category": "access_control",
        "cwe": "CWE-306",
        "risk_level": "low",
        "param": "",
        "method": "GET",
        "title": "安装/配置页未认证可达（信号自动确认）",
        "impact": "安装/重置类页面未认证可访问，可能允许重置数据库或泄露配置。",
        "remediation": "对安装/配置页面强制认证，生产环境移除或禁用。",
        "probe_template": (
            "对 setup/install 类渠道：未认证 GET 请求目标页面，若返回 200 且响应含安装/重置表单"
            "（如 Create / Reset Database），输出 VERDICT:SETUP_UNAUTH_CONFIRMED 并附响应摘要；"
            "否则输出 VERDICT:NOT_PRESENT 并附状态码。"
        ),
        "verdict_markers": ("SETUP_UNAUTH_CONFIRMED", "SETUP_UNAUTH_CODE=200", "SETUP_UNAUTH=1"),
        "raw_patterns": (
            re.compile(r"setup.{0,120}(create / reset database|reset database|installation)", re.I),
            re.compile(r"(create / reset database|reset database|database setup)", re.I),
            re.compile(r"setup.{0,20}code[= ]+200", re.I),
        ),
        "url_hint": ("setup",),
    },
}
