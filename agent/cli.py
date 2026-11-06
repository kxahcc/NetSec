"""Compatibility launcher for the single V2 control-plane CLI.

The former local Agent runtime, planner loop and Textual workbench are retired.
All product commands now live in ``netsec_control_plane.cli`` so there is only
one executable control-plane path.
"""

from __future__ import annotations

from netsec_control_plane.cli import main

__all__ = ["main"]
