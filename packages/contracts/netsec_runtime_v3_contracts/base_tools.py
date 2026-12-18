from __future__ import annotations

from typing import Any


# These capabilities are the Runtime V3 resident base surface. They are
# available from turn zero whenever the ExecutionEnvironment advertises the
# required feature and a provider handler is registered. Preset/Role guidance
# may restrict non-base work, but cannot make one of these schemas disappear.
RESIDENT_BASE_CAPABILITY_IDS = frozenset(
    {
        "capability.search",
        "skill.search",
        "artifact.read",
        "shell.exec",
        "exec.process.run",
        "python.execute",
        "quickjs.execute",
        "whitebox.file.read",
        "repair.file.write",
        "repair.file.replace",
        "web.http.request",
        "api.http.request",
        "web.session.login",
        "web.browser.inspect",
        "web.browser.evaluate",
        "web.browser.interact",
    }
)


_RESIDENT_ENVIRONMENT_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "shell.exec": ("supports_shell",),
    "exec.process.run": ("supports_shell",),
    "python.execute": ("supports_shell",),
    "whitebox.file.read": ("supports_persistent_workspace",),
    "repair.file.write": ("supports_persistent_workspace",),
    "repair.file.replace": ("supports_persistent_workspace",),
    "web.session.login": ("supports_browser",),
    "web.browser.inspect": ("supports_browser",),
    "web.browser.evaluate": ("supports_browser",),
    "web.browser.interact": ("supports_browser",),
}


def is_resident_base_capability(value: Any) -> bool:
    if isinstance(value, str):
        capability_id = value
    else:
        capability_id = str(getattr(value, "capability_id", "") or "")
    return capability_id in RESIDENT_BASE_CAPABILITY_IDS


def environment_support_reason(
    capability_id: str,
    environment: Any,
) -> str:
    required = _RESIDENT_ENVIRONMENT_REQUIREMENTS.get(capability_id, ())
    missing = [
        flag
        for flag in required
        if getattr(environment, flag, False) is not True
    ]
    if not missing:
        return ""
    return "environment unsupported: " + ",".join(missing)
