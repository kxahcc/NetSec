"""The judge contract does not ask for a CWE it cannot have."""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.class_vocabulary import is_vulnerability_class  # noqa: E402


def test_inventory_classes_do_not_need_a_cwe() -> None:
    """A login interface or a technology fingerprint is inventory, not a CVE.

    Measured on eng_phase1e_final_20261025: the judge marked the login-interface
    finding accepted but had no CWE to name, the contract retried three times,
    and the run ended with zero vulnerability verdicts.
    """

    assert not is_vulnerability_class("login-interface")
    assert not is_vulnerability_class("technology_disclosure")
    assert not is_vulnerability_class("admin_interface")


def test_vulnerability_classes_still_need_a_cwe() -> None:
    """A vulnerability class is a claim about what is wrong; it must name one."""

    assert is_vulnerability_class("sqli")
    assert is_vulnerability_class("xss")
    assert is_vulnerability_class("command_injection")
