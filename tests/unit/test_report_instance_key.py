"""Identity rules behind the instance-level report de-duplication.

Two failure modes have to be avoided at once: a single instance split across
several reworded rows (the operator's complaint), and two different findings
collapsed into one row because they merely share a category and a target.  The
rules below pin both directions.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.reporting import _finding_instance_key  # noqa: E402


def test_query_string_and_wording_are_not_part_of_the_identity() -> None:
    first = _finding_instance_key(
        url="http://app.test/vulnerabilities/exec/?id=1",
        category="command_injection",
        param="ip",
        title="module present behind auth gate",
    )
    second = _finding_instance_key(
        url="http://app.test/vulnerabilities/exec/?id=2",
        category="command_injection",
        param="ip",
        title="DVWA command injection module at /vulnerabilities/exec/ (ip parameter)",
    )
    assert first == second
    assert first == ("command_injection", "/vulnerabilities/exec", "ip")


def test_different_parameters_of_one_endpoint_stay_separate() -> None:
    first = _finding_instance_key(
        url="http://app.test/vulnerabilities/xss_s/",
        category="xss",
        param="mtxMessage",
        title="stored XSS",
    )
    second = _finding_instance_key(
        url="http://app.test/vulnerabilities/xss_s/",
        category="xss",
        param="txtName",
        title="stored XSS",
    )
    assert first != second


def test_target_less_rows_use_the_origin_embedded_in_the_title() -> None:
    first = _finding_instance_key(
        url="",
        category="technology-disclosure",
        param="",
        title="Web server disclosure: Apache/2.4.25 (Debian): http://app.test/login.php",
    )
    second = _finding_instance_key(
        url="",
        category="technology-disclosure",
        param="",
        title="Web server disclosure: Apache/2.4.25 (Debian): http://app.test/modules/",
    )
    assert first == second == ("technology_disclosure", "http://app.test", "")


def test_different_fingerprints_without_a_target_keep_their_own_rows() -> None:
    apache = _finding_instance_key(
        url="",
        category="technology",
        param="",
        title="Technology fingerprint: Apache HTTP Server 2.4.25",
    )
    debian = _finding_instance_key(
        url="",
        category="technology",
        param="",
        title="Technology fingerprint: Debian",
    )
    assert apache != debian


def test_same_category_on_different_endpoints_stays_separate() -> None:
    sqli = _finding_instance_key(
        url="http://app.test/vulnerabilities/sqli/?id=1",
        category="sqli",
        param="id",
        title="SQL injection module",
    )
    blind = _finding_instance_key(
        url="http://app.test/vulnerabilities/sqli_blind/?id=1",
        category="sqli",
        param="id",
        title="blind SQL injection module",
    )
    assert sqli != blind
