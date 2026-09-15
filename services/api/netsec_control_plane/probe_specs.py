# -*- coding: utf-8 -*-
"""Declarative vulnerability-class capability specs.

The table itself lives in ``configs/completion-classes.yaml`` -- one data
source shared with the completion layer (readback patterns), the verdict
markers and the capability-probe URL shapes.  This module only exposes it under
the name callers already use, so adding a class is one YAML entry instead of
four edits in four files.
"""
from __future__ import annotations

from typing import Any

from .completion_classes import probe_specs as _probe_specs

CLASS_PROBE_SPECS: dict[str, dict[str, Any]] = _probe_specs()
