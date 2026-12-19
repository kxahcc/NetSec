"""Every connector check the platform publishes has words in the console.

The probe and the config validator publish a check id, a status and (when it has one) a detail.
They used to publish an English summary and remediation too, which nothing rendered -- and which
could not be rendered under a Chinese heading without leaking English.  The id is the code now,
so this guard compares the console's table against the ids the producers can emit, in both
directions: an id with no phrase would print the id, and a phrase nothing publishes is a second
source for a check that no longer exists.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"
PRODUCERS = ("mcp_probe.py", "mcp_config.py", "route_mcp_connectors.py", "mcp_tool_call.py")
TABLE = REPO_ROOT / "apps" / "web" / "src" / "product" / "mcp-check-messages.ts"
LOCALES = (
    REPO_ROOT / "apps" / "web" / "src" / "locales" / "generated.ts",
    REPO_ROOT / "apps" / "web" / "src" / "i18n.tsx",
)


def _published_check_ids() -> set[str]:
    ids: set[str] = set()
    for name in PRODUCERS:
        path = CONTROL_PLANE / name
        if not path.exists():
            continue
        source = path.read_text(encoding="utf-8")
        ids.update(re.findall(r'check_id="([a-z0-9_]+)"', source))
    return ids


def _table_codes(marker: str) -> set[str]:
    source = TABLE.read_text(encoding="utf-8")
    start = source.index(marker)
    block = source[start : source.index("\n};", start)]
    return {match.group(1) for match in re.finditer(r'^\s*"([^"]+)"\s*:', block, re.M)}


def _table_phrases() -> set[str]:
    source = TABLE.read_text(encoding="utf-8")
    return {match.group(1) for match in re.finditer(r':\s*"([^"{}]+)",', source)}


def test_every_check_id_the_platform_publishes_has_words() -> None:
    published = _published_check_ids()
    named = _table_codes("const MCP_CHECK_KEYS") | _table_codes("const MCP_CHECK_STATUS_KEYS")
    heads = {code.split(":", 1)[0] for code in named}
    assert len(published) >= 15, f"read only {len(published)} check id(s); the guard is vacuous"
    missing = sorted(published - heads)
    assert missing == [], (
        "these checks reach the operator with no phrase in the console's table: "
        + ", ".join(missing)
    )
    stale = sorted(heads - published)
    assert stale == [], (
        "the console's table names checks no producer publishes: " + ", ".join(stale)
    )


def test_every_phrase_exists_in_both_catalogues() -> None:
    phrases = _table_phrases()
    assert len(phrases) >= 20, f"read only {len(phrases)} phrase(s); the guard is vacuous"
    catalogue = "".join(path.read_text(encoding="utf-8") for path in LOCALES)
    missing = sorted(phrase for phrase in phrases if f'"{phrase}"' not in catalogue)
    assert missing == [], (
        "these phrases are not in the locale catalogues, so the console would print the key: "
        + ", ".join(missing)
    )
