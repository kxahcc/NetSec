"""The Stage-1 graph this product runs.

Until 2026-09-18 this module also carried the 16-node / 67-edge methodology graph and an
environment variable that chose between the two.  That made "which orchestration is live?"
an environment fact: a restart that did not set the variable silently ran the old graph
for three minutes while the readings looked like a fix that had not taken effect
(measured 2026-09-18; the history is in docs/history/legacy/v2).  A second compilable graph is not a
fallback; it is a second product, and the name of the variable that used to select it is
deliberately not repeated here so that a scan for it stays meaningful.

The methodology graph is gone.  The product now has two bounded graph sessions:
the Stage-1 graph in this module and the persistent Host target-agent loop in
``host_target_loop``.  Stage 1 ends at target selection; Host owns target-bound
hypotheses, tools, judging and settlement.  Neither graph may invoke the other's
legacy stage machinery.
"""

from __future__ import annotations

from .models import AgentGraphSpec


def canonical_graph_spec() -> AgentGraphSpec:
    """The canonical Stage-1 graph used by the global product session."""

    from .obligation_graph_spec import build_obligation_graph_spec

    return build_obligation_graph_spec()
