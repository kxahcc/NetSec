"""r11: a relative ``Location: login.php`` became the endpoint ``http://login.php``.

``_absolute_url`` treated "contains a dot" as "is a hostname", so any relative
file reference (login.php, view_source.php, index.html) was glued onto a bare
scheme instead of resolved against the page it came from.  That produced
off-origin endpoints in the coverage report and hid the real one.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))

from netsec_web_intel_agent.web_surface import _absolute_url  # noqa: E402


def test_relative_file_reference_resolves_against_the_page() -> None:
    assert (
        _absolute_url("login.php", base_url="http://192.168.78.1:9100/")
        == "http://192.168.78.1:9100/login.php"
    )
    assert (
        _absolute_url(
            "view_source.php?id=1",
            base_url="http://192.168.78.1:9100/vulnerabilities/sqli/",
        )
        == "http://192.168.78.1:9100/vulnerabilities/sqli/view_source.php?id=1"
    )
    assert (
        _absolute_url("index.html", base_url="http://target.test:8080/deep/page/")
        == "http://target.test:8080/deep/page/index.html"
    )


def test_absolute_and_root_relative_forms_stay_correct() -> None:
    assert (
        _absolute_url("/about.php", base_url="http://192.168.78.1:9100/")
        == "http://192.168.78.1:9100/about.php"
    )
    assert (
        _absolute_url("https://cdn.example.com/x.js", base_url="http://t/")
        == "https://cdn.example.com/x.js"
    )
    assert (
        _absolute_url("//cdn.example.com/x.js", base_url="https://t/")
        == "https://cdn.example.com/x.js"
    )


def test_bare_host_redirect_is_still_a_host() -> None:
    assert _absolute_url("other.example.com", base_url="http://target.test/") == "http://other.example.com"
    assert _absolute_url("", base_url="http://target.test/") is None
