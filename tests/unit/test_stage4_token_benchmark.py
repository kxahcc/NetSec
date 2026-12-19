"""G21: cross-provider token estimation benchmark.

The ASCII estimate must stay within 15% of a real tokenizer (cl100k_base,
the closest public approximation for OpenAI-compatible gateways) across
provider-style payloads: natural language, Chinese, JSON contracts, code and
mixed tool output.  The benchmark is deterministic (fixed corpus) and runs
when tiktoken is available; without tiktoken the CJK-aware heuristic is the
reference and the test only checks structural sanity.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import _estimate_text_tokens  # noqa: E402

CORPUS = {
    "english_nl": (
        "The Agent decided to probe the login endpoint with a bounded request pair "
        "and recorded the response delta as evidence. Evidence Judge accepted the "
        "candidate only after the canary contract matched."
    ) * 6,
    "chinese_nl": (
        "子 Agent 对登录接口执行了有界请求对，并把响应差分记录为证据。证据裁判在 canary 契约命中后"
        "才接受候选发现；登录墙通道先走凭据泄露检索、测试身份与有界 hydra，而不是单次 302 就判死。"
    ) * 6,
    "json_contract": (
        '{"status":"completed","summary":"node finished","evidence_refs":["ev_tool_abc123"],'
        '"repair_actions":[],"failure_attribution":{"category":"","blockers":[]}}'
    ) * 20,
    "code": (
        "def probe(url):\n"
        "    r = requests.get(url, timeout=10, allow_redirects=False)\n"
        "    return (r.status_code, len(r.text), r.headers.get('Set-Cookie'))\n"
    ) * 20,
    "tool_output": (
        "[+] Target: http://127.0.0.1:8080/DVWA/login.php\n"
        "[+] Status: 200, Length: 5120, Server: Apache/2.4.57\n"
        "[-] auth bypass failed: session cookie not issued\n"
    ) * 15,
}


def _estimate_with_tokenizer(text: str) -> int:
    import tiktoken

    enc = tiktoken.get_encoding("cl100k_base")
    return max(1, len(enc.encode(text)))


def test_cross_provider_estimate_error_within_15_percent() -> None:
    try:
        import tiktoken  # noqa: F401
    except Exception:  # noqa: BLE001 - optional dependency
        return
    for name, text in CORPUS.items():
        reference = _estimate_with_tokenizer(text)
        estimated = _estimate_text_tokens(text)
        assert reference > 0
        error = abs(estimated - reference) / reference
        assert error < 0.15, (
            f"{name}: estimate {estimated} vs tokenizer {reference} ({error:.1%} > 15%)"
        )


def test_cjk_heuristic_fallback_sanity() -> None:
    # The CJK-aware fallback must not collapse to the old chars//4 undercount.
    chinese = "安全测试证据判定" * 200
    assert _estimate_text_tokens(chinese) > len(chinese) // 4
