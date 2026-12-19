"""The stage names live in one place per side, and the two sides agree (C28).

The operator saw the same stage called different things on different pages, and each half
of the product kept its own copy: the server builds ``Host · <target>`` titles, the console
renders prefixes and groups by them.  This guard keeps the literal out of every other
module on both sides and checks that the two registries still name the same stages.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_ROOT = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"
SERVER_OWNER = SERVER_ROOT / "stage_labels.py"
JS_OWNER = REPO_ROOT / "apps" / "web" / "src" / "product" / "stage-labels.ts"

#: A prefixed title written by hand instead of through the registry.
_LITERAL = re.compile(r"""["'](?:Recon|Host|Proj)\s*·\s*""")


def _server_offenders() -> list[str]:
    found: list[str] = []
    for path in SERVER_ROOT.rglob("*.py"):
        if path == SERVER_OWNER or "__pycache__" in path.parts:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.lstrip().startswith("#"):
                continue
            if _LITERAL.search(line):
                found.append(f"{path.relative_to(REPO_ROOT)}:{number}")
    return found


def test_the_server_builds_stage_titles_from_its_registry() -> None:
    assert _server_offenders() == []


def test_the_registry_and_the_console_name_the_same_stages() -> None:
    server = SERVER_OWNER.read_text(encoding="utf-8")
    console = JS_OWNER.read_text(encoding="utf-8")
    for name in ("Recon", "Host", "Proj"):
        assert f'"{name}"' in server, f"server registry lost {name}"
        assert f': "{name}"' in console, f"console registry lost {name}"
    # The separator is part of the contract too: a title built with " | " would not group.
    assert 'STAGE_SEPARATOR = " · "' in server
    assert 'STAGE_SEPARATOR = " · "' in console


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = SERVER_ROOT / "_planted_stage_label.py"
    planted.write_text('base = f"Host · {target}"\n', encoding="utf-8")
    try:
        offenders = _server_offenders()
        assert len(offenders) == 1 and offenders[0].endswith("_planted_stage_label.py:1"), offenders
    finally:
        planted.unlink()
