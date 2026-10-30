from __future__ import annotations

from agent.core.credentials import credential_candidates, resolve_secret_ref


def test_web_login_candidates_cover_generic_password_default() -> None:
    payload = credential_candidates(
        service="http",
        include_defaults=True,
        include_env=False,
        max_candidates=8,
    )
    candidates = {
        str(item.get("credential_id") or ""): item
        for item in payload.get("candidates", ())
        if isinstance(item, dict)
    }

    candidate = candidates["http_admin_password"]
    assert candidate["username"] == "admin"
    assert candidate["password_ref"] == "candidate:http_admin_password"
    assert "web_login_form" in candidate["usable_tools"]
    assert resolve_secret_ref("candidate:http_admin_password") == "password"
