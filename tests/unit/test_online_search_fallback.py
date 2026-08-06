from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_knowledge_service.online_search import (  # noqa: E402
    KnowledgeOnlineSearchGateway,
    KnowledgeOnlineSearchRequest,
    _parse_bing_results,
)


BING_HTML = """
<html><body>
  <li class="b_algo">
    <h2><a href="https://nvd.nist.gov/vuln/detail/CVE-2021-44228">NVD - CVE-2021-44228</a></h2>
    <p>Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration allow remote code execution.</p>
  </li>
  <li class="b_algo">
    <a href="https://logging.apache.org/log4j/2.x/security.html"><h2>Apache Log4j Security Vulnerabilities</h2></a>
    <p>Guidance and fixed versions for Log4j security issues.</p>
  </li>
</body></html>
"""


def test_parse_bing_results_extracts_blocks() -> None:
    rows = _parse_bing_results(BING_HTML)
    assert len(rows) == 2
    assert rows[0]["title"] == "NVD - CVE-2021-44228"
    assert rows[0]["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert "Apache Log4j2" in rows[0]["snippet"]


def test_html_search_falls_back_from_dead_provider_to_bing(monkeypatch) -> None:
    def fake_fetch(url: str, headers: dict, data: bytes | None, timeout_seconds: int):
        if "duckduckgo.com" in url:
            raise RuntimeError("Direct HTTP fetch failed: [Errno 101] Network is unreachable")
        assert "bing.com" in url
        return 200, BING_HTML, "text/html"

    monkeypatch.delenv("NETSEC_HTML_SEARCH_URL", raising=False)
    gateway = KnowledgeOnlineSearchGateway(fetch=fake_fetch)
    request_model = KnowledgeOnlineSearchRequest(
        actor_id="test",
        query="CVE-2021-44228",
        max_results=2,
        timeout_seconds=5,
        persist_results=False,
    )
    response = gateway.search(request_model)
    assert len(response.results) == 2
    assert response.results[0].url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert not response.warnings


def test_html_search_reports_failure_when_all_providers_dead(monkeypatch) -> None:
    def fake_fetch(url: str, headers: dict, data: bytes | None, timeout_seconds: int):
        raise RuntimeError("Direct HTTP fetch failed: [Errno 101] Network is unreachable")

    monkeypatch.delenv("NETSEC_HTML_SEARCH_URL", raising=False)
    gateway = KnowledgeOnlineSearchGateway(fetch=fake_fetch)
    request_model = KnowledgeOnlineSearchRequest(
        actor_id="test",
        query="CVE-2021-44228",
        max_results=2,
        timeout_seconds=5,
        persist_results=False,
    )
    response = gateway.search(request_model)
    assert response.results == ()
    assert any("failed on all providers" in warning for warning in response.warnings)
