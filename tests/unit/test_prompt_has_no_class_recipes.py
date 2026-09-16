"""F33: no per-class verification recipe in the platform prompt.

``_host_stage_guidance`` carried a seventeen-class recipe table -- ``SQLi ->
sqlmap_safe_probe``, ``SSTI -> {{1337*7}} ... 9359``, ``LFI -> /etc/passwd`` and so
on.  It never decided anything (the judge does), but it is exactly the platform
knowledge the design keeps out of product code: a fixed list that helps the
classes somebody wrote down and silently says nothing about every other class.

The knowledge is not lost by removing it: the skill plane carries the OWASP WSTG
4.2 methodology per class (125 skills, one per test), which the model retrieves on
demand -- the same mechanism F13 wires up.  What the platform keeps is what is
true for every class on every target: the proof must be payload-driven,
request-bound, attributable and target-bound.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import _host_stage_guidance  # noqa: E402


class _Store:
    def get_web_assessment(self, _engagement_id: str) -> None:
        return None

    def list_host_runs(self, _engagement_id: str) -> list:
        return []


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload
        self.run_id = "run-1"


#: One recent tool call so the guidance blocks actually render (an empty run takes
#: the "nothing happened yet" early return, which is not what these tests are about).
_RECENT = _Event(
    "agent_runtime.tool_call_completed",
    {
        "tool_id": "curl_http_probe",
        "status": "completed",
        "summary": "GET http://192.168.78.1:9100/somewhere/ -> 200",
    },
)


def _guidance_text(node_id: str = "l4_control_validation") -> str:
    guidance = _host_stage_guidance(
        "eng-1", "run-1", node_id, None, [_RECENT], active_store=_Store()
    )
    return json.dumps(guidance, ensure_ascii=False)


def test_the_prompt_carries_no_per_class_recipe() -> None:
    text = _guidance_text()
    for recipe in (
        "sqlmap_safe_probe",
        "{{1337*7}}",
        "9359",
        "/etc/passwd",
        "hydra",
        "alg 为 none",
        "root:x:",
        "Index of /",
        "JSONP",
        "marker 文件",
    ):
        assert recipe not in text, f"platform is still handing out the {recipe} recipe"


def test_the_model_is_pointed_at_the_skill_plane_instead() -> None:
    text = _guidance_text()
    assert "技能库" in text or "skill" in text.lower()
    assert "检索" in text
    # The generic constraint stays: a proof must be target-bound and attributable,
    # whatever the class is called.
    assert "绑定目标" in text or "target-bound" in text


def test_the_generic_session_lesson_survives() -> None:
    """It is a causal fact about login walls, not a class recipe."""

    text = _guidance_text()
    assert "Set-Cookie" in text
    assert "会话" in text


def test_the_skill_plane_really_carries_the_class_methodology() -> None:
    """The removal is only safe because the knowledge lives somewhere reachable."""

    wstg = ROOT / "skills" / "cyberstrike" / "WEB" / "OWASP_WSTG_4.2"
    skills = [path for path in wstg.iterdir() if path.is_dir()] if wstg.exists() else []
    assert len(skills) >= 50, f"expected the WSTG skill family, found {len(skills)}"
    with_body = 0
    for skill in skills:
        body = skill / "SKILL.md"
        if body.exists() and len(body.read_text(encoding="utf-8", errors="ignore")) > 400:
            with_body += 1
    assert with_body >= 50, f"only {with_body} skills carry content"
