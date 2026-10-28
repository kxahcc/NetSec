from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import _agent_context_skills  # noqa: E402
from netsec_skill_service import SkillRegistry  # noqa: E402


def test_task_forced_skills_enter_the_agent_context() -> None:
    available, _total, forced, _warnings = _agent_context_skills(
        SkillRegistry(),
        events=(),
        mission_id="",
        conversation_id="",
        target_assets=(),
        assessment=None,
        forced_skill_names=("file-upload-validation",),
    )

    assert any(item.name == "file-upload-validation" for item in available)
    assert [item.name for item in forced] == ["file-upload-validation"]
    assert forced[0].body
