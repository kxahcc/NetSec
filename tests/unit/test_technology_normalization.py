"""Technology/version normalisation is a Stage-1 foundation: version mapping to
known exposures and supply-chain follow-up both depend on it.  These cases are
protocol/vendor level (no lab-specific expectations)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_web_intel_agent import (  # noqa: E402
    normalize_technology_tokens,
    split_technology_token,
)


def test_version_shapes_are_parsed_generically() -> None:
    cases = {
        "Apache/2.4.25 (Debian)": ("Apache HTTP Server", "2.4.25"),
        "Apache HTTP Server:2.4.25": ("Apache HTTP Server", "2.4.25"),
        "Apache HTTP Server 2.4.25": ("Apache HTTP Server", "2.4.25"),
        "nginx 1.24.0": ("nginx", "1.24.0"),
        "WordPress[5.8]": ("WordPress", "5.8"),
        "jQuery v3.6.0": ("jQuery", "3.6.0"),
        "OpenSSL 1.1.1k": ("OpenSSL", "1.1.1k"),
        "IIS/10.0": ("Microsoft IIS", "10.0"),
        "cpe:/a:apache:http_server:2.4.49": ("Apache HTTP Server", "2.4.49"),
    }
    for raw, expected in cases.items():
        token = split_technology_token(raw)
        assert (token.name, token.version) == expected, raw


def test_bracketed_whatweb_style_values_keep_versions_and_titles() -> None:
    # whatweb prints ``PHP[5.6.31]`` and ``Title[Product vX.Y]``; both carry the
    # component version the inventory needs.
    php = split_technology_token("PHP[5.6.31]")
    assert (php.name, php.version) == ("PHP", "5.6.31")

    titled = split_technology_token("Title[Acme Portal v2.10]")
    assert (titled.name, titled.version) == ("Acme Portal", "2.10")

    versioned_os = split_technology_token("HTTPServer[Debian Linux]")
    assert versioned_os.name in {"Debian", "Debian Linux"}
    assert versioned_os.version == ""


def test_non_technology_signals_are_routed_out_of_the_inventory() -> None:
    technologies, signals = normalize_technology_tokens(
        [
            "PHP[5.6.31]",
            "title:404 Not Found",
            "favicon:123456",
            "cdn-provider:Cloudflare",
            "waf-provider:None",
            "country:RESERVED",
        ]
    )
    assert technologies == ("PHP 5.6.31",)
    assert signals["title"] == ("404 Not Found",)
    assert signals["favicon"] == ("123456",)
    assert signals["cdn"] == ("Cloudflare",)
    assert "waf" not in signals  # "None" is a placeholder, not a provider


def test_duplicate_products_merge_and_keep_the_versioned_variant() -> None:
    technologies, _signals = normalize_technology_tokens(
        ["PHP", "php 8.2.1", "PHP/8.2.2", "Apache", "Apache HTTP Server:2.4.58"]
    )
    assert "PHP 8.2.2" in technologies
    assert technologies.count("PHP 8.2.2") == 1
    assert "Apache HTTP Server 2.4.58" in technologies
    assert not any(token == "PHP" for token in technologies)
