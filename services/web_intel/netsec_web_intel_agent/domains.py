from __future__ import annotations

import ipaddress

"""Small registrable-domain helpers used by intake and passive discovery.

The system intentionally avoids a full Public Suffix List dependency.  The
multi-label suffix set below covers the suffixes operators realistically use
(China, HK/MO/TW, UK, AU, JP, KR, SG, IN, US, BR, MX, AR, RU, NZ, SA, TR and a
few generic ones).  Anything outside the set falls back to the last two labels
as the registrable domain, which is correct for the common ``www.example.com``
and ``mail.example.net`` cases.
"""

MULTI_LABEL_PUBLIC_SUFFIXES = frozenset(
    {
        # China
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
        # Hong Kong / Macau / Taiwan
        "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
        "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
        "com.mo", "net.mo", "org.mo", "edu.mo", "gov.mo",
        # United Kingdom
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk",
        "plc.uk", "sch.uk",
        # Australia
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        # Japan
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "gr.jp", "ad.jp",
        "ed.jp", "lg.jp",
        # Korea
        "co.kr", "or.kr", "ac.kr", "re.kr", "go.kr", "ne.kr", "pe.kr",
        # Singapore
        "com.sg", "org.sg", "edu.sg", "gov.sg", "net.sg",
        # India
        "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
        "ac.in", "edu.in", "gov.in", "res.in",
        # United States
        "com.us", "org.us", "net.us", "gov.us", "edu.us",
        # Latin America
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx",
        "com.ar", "org.ar", "net.ar", "gob.ar", "edu.ar",
        # Europe / Russia
        "com.ru", "net.ru", "org.ru", "edu.ru", "gov.ru",
        "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
        "com.sa", "org.sa", "net.sa", "edu.sa", "gov.sa",
        "com.tr", "org.tr", "net.tr", "edu.tr", "gov.tr",
    }
)


def normalize_domain(host: str) -> str:
    """Normalize a bare hostname for comparison."""

    without_scheme = str(host).split("://", 1)[-1]
    value = without_scheme.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if not value:
        raise ValueError("domain cannot be empty")
    return value.encode("idna").decode("ascii")


def public_suffix(host: str) -> str:
    """Return the public suffix of a hostname (best-effort, no PSL database)."""

    normalized = normalize_domain(host)
    labels = normalized.split(".")
    if len(labels) <= 2:
        return normalized
    if ".".join(labels[-2:]) in MULTI_LABEL_PUBLIC_SUFFIXES:
        return ".".join(labels[-2:])
    return labels[-1]


def registrable_domain(host: str) -> str:
    """Return the registrable (parent) domain for a hostname.

    ``www.nwafu.edu.cn`` -> ``nwafu.edu.cn``
    ``mail.example.com`` -> ``example.com``
    ``example.com`` -> ``example.com``
    """

    normalized = normalize_domain(host)
    labels = normalized.split(".")
    suffix_labels = public_suffix(normalized).count(".") + 1
    if len(labels) <= suffix_labels + 1:
        return normalized
    return ".".join(labels[-(suffix_labels + 1) :])


def is_subdomain(host: str) -> bool:
    """Return True when ``host`` is a subdomain of a registrable domain.

    An IP address (or CIDR) is never a subdomain, but public-suffix logic treats
    the octets as labels: a bare IPv4 literal yields a bogus "registrable domain"
    made of its last two labels, and intake then registered the literal as a
    SUBDOMAIN node.  The rest of the pipeline had to filter that data-quality
    noise back out (``stage2_readiness._is_ip_valued_subdomain``).
    """

    text = str(host or "").strip().rstrip(".")
    if not text:
        return False
    try:
        ipaddress.ip_address(text.split("/", 1)[0])
        return False
    except ValueError:
        pass
    try:
        normalized = normalize_domain(text)
    except ValueError:
        return False
    return registrable_domain(normalized) != normalized
