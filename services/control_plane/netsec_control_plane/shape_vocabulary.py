"""The one list of evidence shapes: what a proof may be *stated* in.

There used to be two lists.  The prompt told the model it could say ``timing``,
``impact_readback`` or ``other:<name it>``; the ledger's judge-side map knew neither of
the first two, so a worker that used the vocabulary it was *given* had its verdict
quietly downgraded, and the escape hatch could never pass at all.  Two lists of the same
fact is how a platform ends up "correcting" a model for following instructions.

This module owns the names.  The judge side adds what each shape requires (depth and
verifier) in ``judgement_ledger.EVIDENCE_SHAPES``, and the prompt side renders the same
names in ``evidence_standard``; both are checked against this list, so the two cannot
drift apart again.
"""

from __future__ import annotations

import re
from typing import Any

#: Every shape a proof may declare.  Generic by design: each one names *how* an effect is
#: demonstrated, never what to send where.  Ordered as a reader would ask them.
EVIDENCE_SHAPE_NAMES: tuple[str, ...] = (
    "readback",
    "differential",
    "callback",
    "cross_identity",
    "browser_execution",
    "timing",
    "impact_readback",
    "state_change_readback",
    "credential_accepted",
    "session_cookie_script_access",
    "session_replay_success",
    "session_fixation_signal",
    "session_identifier_sequence_observation",
    "unauthenticated_reachable",
    "response_bound",
    "version_association",
)

#: The escape hatch: a shape the model names itself.  It is not a loophole -- the name
#: has to be a token, the row has to cite a target-bound reference, and the row has to say
#: why that mechanism proves this class (see the judge contract).  What it must not be is
#: impossible, which is what "a fixed list and nothing else" made it.
CUSTOM_SHAPE_PREFIX = "other:"
CUSTOM_SHAPE_PLACEHOLDER = f"{CUSTOM_SHAPE_PREFIX}<name it>"

_CUSTOM_NAME = re.compile(r"^[a-z][a-z0-9_\- ]{1,64}$")


def is_custom_shape(value: Any) -> bool:
    """Whether a declared shape is the model's own mechanism (``other:<name>``)."""

    return str(value or "").strip().lower().startswith(CUSTOM_SHAPE_PREFIX)


def custom_shape_name(value: Any) -> str:
    """The mechanism name inside ``other:<name>`` ("" when there is none)."""

    text = str(value or "").strip()
    if not is_custom_shape(text):
        return ""
    name = text.split(CUSTOM_SHAPE_PREFIX, 1)[1].strip().lower()
    return name if _CUSTOM_NAME.match(name) else ""
