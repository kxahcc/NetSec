"""The pipeline's stage names, written once (C28).

The operator saw the same stage called different things on different pages, and the two
halves of the product each wrote their own copy: the backend builds mission titles
(``Host · <target>``) while the console renders prefixes and groups by them
(``apps/web/src/product/stage-labels.ts``).  Two copies of a proper noun drift.

This module owns the server's copy.  The names are deliberately **not localized** -- they
are proper nouns of the pipeline, and anything localized happens after the prefix -- and a
guard (`tests/guard/test_the_stage_names_have_one_source.py`) keeps the literal out of
every other module and checks that the two sides still agree.
"""

from __future__ import annotations

STAGE_PREFIX_RECON = "Recon"
STAGE_PREFIX_HOST = "Host"
STAGE_PREFIX_PROJECT = "Proj"
STAGE_SEPARATOR = " · "


def stage_prefix_for(mission_type: str) -> str:
    """The prefix for a mission type: the host lane is ``Host``, everything else ``Recon``."""

    return STAGE_PREFIX_HOST if str(mission_type or "").strip() == "host_pentest" else STAGE_PREFIX_RECON


def stage_title(mission_type: str, target: str) -> str:
    """``Host · <target>`` / ``Recon · <target>``, prefixed exactly once."""

    prefix = stage_prefix_for(mission_type)
    rest = str(target or "").strip()
    for token in (STAGE_PREFIX_RECON, STAGE_PREFIX_HOST, STAGE_PREFIX_PROJECT, "ASM", "Mapping"):
        marker = f"{token}{STAGE_SEPARATOR}"
        if rest.startswith(marker):
            rest = rest[len(marker) :].strip()
            break
    return f"{prefix}{STAGE_SEPARATOR}{rest}"
