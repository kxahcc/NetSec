"""General technology-fingerprint normalisation.

Stage-1 surface mapping is the foundation for everything downstream: version
mapping to known exposures, supply-chain follow-up, and prioritising what the
Host stage should validate.  Raw tool output, however, arrives as free-form
tokens in several shapes (``Apache/2.4.25``, ``Apache HTTP Server:2.4.25``,
``PHP[5.6.31]``, ``nginx 1.24.0``, ``wordpress 6.4.2``) mixed with signals that
are not technologies at all (page titles, favicon hashes, WAF/CDN provider
markers).

This module turns any of those into a canonical ``"<Product> <version>"`` token
and reports the non-technology signals separately, so the inventory can show a
real name/version pair instead of "version not identified".  The mapping is
protocol/vendor level and intentionally contains no lab-specific entries.
"""

from __future__ import annotations

import re
from typing import Iterable, NamedTuple


class TechnologyToken(NamedTuple):
    name: str
    version: str
    raw: str


# Product aliases: vendor/tool spellings that appear in real fingerprints.
# Keys are lowercase; values are the canonical display name.
PRODUCT_ALIASES: dict[str, str] = {
    "apache": "Apache HTTP Server",
    "apache http server": "Apache HTTP Server",
    "apache httpd": "Apache HTTP Server",
    "httpd": "Apache HTTP Server",
    "apache tomcat": "Apache Tomcat",
    "tomcat": "Apache Tomcat",
    "nginx": "nginx",
    "openresty": "OpenResty",
    "iis": "Microsoft IIS",
    "microsoft-iis": "Microsoft IIS",
    "microsoft iis": "Microsoft IIS",
    "php": "PHP",
    "php-fpm": "PHP-FPM",
    "asp.net": "ASP.NET",
    "aspnet": "ASP.NET",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgresql": "PostgreSQL",
    "redis": "Redis",
    "mongodb": "MongoDB",
    "elasticsearch": "Elasticsearch",
    "openssl": "OpenSSL",
    "openssh": "OpenSSH",
    "node.js": "Node.js",
    "nodejs": "Node.js",
    "node": "Node.js",
    "express": "Express",
    "django": "Django",
    "flask": "Flask",
    "spring": "Spring Framework",
    "spring boot": "Spring Boot",
    "laravel": "Laravel",
    "rails": "Ruby on Rails",
    "ruby on rails": "Ruby on Rails",
    "wordpress": "WordPress",
    "joomla": "Joomla",
    "drupal": "Drupal",
    "jenkins": "Jenkins",
    "gitlab": "GitLab",
    "grafana": "Grafana",
    "kibana": "Kibana",
    "jquery": "jQuery",
    "bootstrap": "Bootstrap",
    "react": "React",
    "vue.js": "Vue.js",
    "vue": "Vue.js",
    "angular": "Angular",
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "amazon cloudfront": "Amazon CloudFront",
    "cloudfront": "Amazon CloudFront",
    "debian": "Debian",
    "debian linux": "Debian",
    "ubuntu": "Ubuntu",
    "centos": "CentOS",
    "red hat enterprise linux": "Red Hat Enterprise Linux",
    "alpine linux": "Alpine Linux",
    "windows server": "Windows Server",
    "linux": "Linux",
}

# Signal prefixes that are not technologies; they belong to dedicated fields.
SIGNAL_PREFIXES: dict[str, str] = {
    "title": "title",
    "favicon": "favicon",
    "favicon-mmh3": "favicon",
    "favicon_mmh3": "favicon",
    "cdn-provider": "cdn",
    "cdn": "cdn",
    "waf-provider": "waf",
    "waf": "waf",
    "country": "country",
    "asn": "asn",
    "asn-org": "asn",
    "asn-number": "asn",
    "ip": "ip",
    "status": "status",
    "httpstatus": "status",
    "redirectlocation": "redirect",
}

_PLACEHOLDER_VALUES = {"", "-", "none", "null", "n/a", "unknown", "not detected"}
_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+._][0-9A-Za-z.]+)*$")
_BRACKET_RE = re.compile(r"^(?P<name>[^\[\]]+)\[(?P<value>[^\[\]]+)\]")
def _from_cpe(token: str) -> TechnologyToken | None:
    """Parse both CPE shapes (``cpe:2.3:a:vendor:product:version`` and
    ``cpe:/a:vendor:product:version``) into a product/version pair."""

    if not token.lower().startswith("cpe:"):
        return None
    parts = [item.strip() for item in token.split(":")]
    rest = parts[1:]
    if rest and re.match(r"^\d+\.\d+$", rest[0]):
        rest = rest[1:]
    if rest and rest[0].lstrip("/").lower() in {"a", "o", "h", "*"}:
        rest = rest[1:]
    if len(rest) < 3:
        return None
    vendor, product, version = rest[0], rest[1], rest[2]
    combined = f"{vendor} {product}".replace("_", " ")
    name = canonical_product(combined)
    if name == combined:
        # The vendor+product combination is not a known pairing; fall back to the
        # product alone (still alias-normalised).
        name = canonical_product(product.replace("_", " "))
    return TechnologyToken(
        name,
        "" if version in {"*", "-"} else version.lstrip("vV"),
        token,
    )


def _version_rank(value: str) -> tuple[int, str]:
    """Rank a version so the most specific/most recent spelling wins a merge."""

    if not value:
        return (0, "")
    return (len(value.split(".")), value)


def _is_version(value: str) -> bool:
    return bool(_VERSION_RE.match(value.strip()))


def canonical_product(value: str) -> str:
    """Map a raw product spelling to its canonical display name."""

    key = " ".join(value.strip().lower().split())
    if not key:
        return ""
    if key in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[key]
    # Drop platform suffixes such as "Apache/2.4.25 (Debian Linux)".
    key = re.split(r"\s*\(", key, maxsplit=1)[0].strip()
    if key in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[key]
    key = key.replace("_", " ")
    if key in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[key]
    return value.strip()


def _split_trailing_version(value: str) -> tuple[str, str]:
    """Split ``"nginx 1.24.0"`` / ``"jQuery v3.6.0"`` into name and version."""

    text = value.strip()
    match = re.match(r"^(?P<name>.+?)[\s:]+v?(?P<version>\d+(?:\.\d+)*(?:[-+._][0-9A-Za-z.]+)*)$", text)
    if match:
        return match.group("name"), match.group("version")
    return text, ""


def split_technology_token(raw: str) -> TechnologyToken:
    """Parse one raw fingerprint token into (name, version, raw)."""

    token = str(raw or "").strip()
    if not token:
        return TechnologyToken("", "", "")

    cpe = _from_cpe(token)
    if cpe is not None:
        return cpe

    bracket = _BRACKET_RE.match(token)
    if bracket:
        name = canonical_product(bracket.group("name"))
        value = bracket.group("value").strip()
        # ``Apache[2.4.25]`` carries the version; ``Title[<product> v1.10]`` carries
        # a product *and* version, which is the most valuable signal of all.
        if _is_version(value):
            return TechnologyToken(name, value.lstrip("vV"), token)
        inner_name, inner_version = _split_trailing_version(value)
        if inner_version and inner_name:
            return TechnologyToken(canonical_product(inner_name), inner_version, token)
        return TechnologyToken(canonical_product(value) or name, "", token)

    name, version = _split_trailing_version(token)
    if not version and "/" in token:
        head, _, tail = token.partition("/")
        tail_clean = tail.split()[0] if tail.split() else tail
        if _is_version(tail_clean):
            name, version = head, tail_clean
    return TechnologyToken(canonical_product(name), version.lstrip("vV"), token)


def normalize_technology_tokens(values: Iterable[str]) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    """Return canonical technology tokens plus the non-technology signals.

    ``technologies`` entries are ``"<Product> <version>"`` when a version is
    known and the bare product otherwise; duplicates are removed while keeping
    the most specific (versioned) occurrence.  ``signals`` maps
    ``title|favicon|cdn|waf|country|asn|ip|status|redirect`` to their raw values
    so callers can populate the dedicated fields instead of the inventory.
    """

    by_product: dict[str, TechnologyToken] = {}
    order: list[str] = []
    signals: dict[str, list[str]] = {}
    for value in values:
        raw = str(value or "").strip()
        if not raw or raw.lower() in _PLACEHOLDER_VALUES:
            continue
        prefix, separator, remainder = raw.partition(":")
        prefix_key = prefix.strip().lower()
        if separator and prefix_key in SIGNAL_PREFIXES and remainder.strip():
            if remainder.strip().lower() in _PLACEHOLDER_VALUES:
                continue
            signals.setdefault(SIGNAL_PREFIXES[prefix_key], []).append(remainder.strip())
            continue
        token = split_technology_token(raw)
        if not token.name or token.name.lower() in _PLACEHOLDER_VALUES:
            continue
        key = token.name.lower()
        current = by_product.get(key)
        if current is None:
            by_product[key] = token
            order.append(key)
            continue
        if _version_rank(token.version) > _version_rank(current.version):
            by_product[key] = token
    technologies = tuple(
        f"{by_product[key].name} {by_product[key].version}".strip() for key in order
    )
    return technologies, {kind: tuple(dict.fromkeys(items)) for kind, items in signals.items()}
