from __future__ import annotations

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
)


def browser_base_capabilities() -> tuple[CapabilityDescriptor, ...]:
    """Stable browser schemas; provider preflight decides live availability."""

    return (
        CapabilityDescriptor(
            capability_id="web.session.login",
            domains=("web", "auth", "browser", "session"),
            description=(
                "Authenticate through a web application's form login in the "
                "task-scoped persistent browser session. Discovers visible "
                "username/password/submit fields generically, submits "
                "credentials, waits for navigation, and returns the resulting "
                "page evidence without echoing credentials."
            ),
            input_schema={
                "url": {"type": "string", "required": True},
                "username": {"type": "string", "required": True},
                "password": {"type": "string", "required": True},
                "username_selector": {"type": "string", "required": False},
                "password_selector": {"type": "string", "required": False},
                "submit_selector": {"type": "string", "required": False},
                "session_identity": {"type": "string", "required": False},
            },
            scope_type="network",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="high",
            supports_cleanup=False,
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={
                "requires_cleanup": False,
                "implicit_session": True,
                "runtime_dependency": "browser",
            },
        ),
        CapabilityDescriptor(
            capability_id="web.browser.inspect",
            domains=("web", "browser"),
            description="Create, navigate or inspect a persistent browser session.",
            input_schema={
                "operation": {"type": "string", "required": False},
                "url": {"type": "string", "required": False},
                "selector": {"type": "string", "required": False},
                "session_identity": {"type": "string", "required": False},
            },
            scope_type="network",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={
                "target_free_operations": ["create", "close", "list"],
                "implicit_session": True,
                "runtime_dependency": "browser",
            },
        ),
        CapabilityDescriptor(
            capability_id="web.browser.evaluate",
            domains=("web", "browser"),
            description=(
                "Execute JavaScript in an existing browser session. Arbitrary "
                "JavaScript may cause target side effects, so approval and "
                "cleanup proof are required."
            ),
            input_schema={
                "expression": {"type": "string", "required": True},
                "session_identity": {"type": "string", "required": False},
            },
            scope_type="network",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="high",
            supports_cleanup=True,
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={
                "implicit_session": True,
                "runtime_dependency": "browser",
            },
        ),
        CapabilityDescriptor(
            capability_id="web.browser.interact",
            domains=("web", "browser"),
            description=(
                "Interact with a persistent browser session using click, fill, "
                "press or wait."
            ),
            input_schema={
                "operation": {"type": "string", "required": True},
                "url": {"type": "string", "required": False},
                "selector": {"type": "string", "required": False},
                "value": {"type": "string", "required": False},
                "expression": {"type": "string", "required": False},
                "key": {"type": "string", "required": False},
                "session_identity": {"type": "string", "required": False},
            },
            scope_type="network",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="high",
            supports_cleanup=True,
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={
                "implicit_session": True,
                "runtime_dependency": "browser",
                "effect_policy": {
                    "argument": "operation",
                    "default_effect": "external_side_effect",
                    "rules": [
                        {
                            "values": ["fill", "wait"],
                            "effect_class": "read_only",
                        }
                    ],
                },
            },
        ),
    )


def python_base_capability(python_binary: str) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id="python.execute",
        domains=("python", "exec"),
        description=(
            "Execute a bounded Python snippet in the configured execution "
            "environment and return exit status, stdout and stderr."
        ),
        input_schema={
            "script": {"type": "string", "required": True},
            "timeout": {"type": "number", "required": False},
        },
        scope_type="none",
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        risk="high",
        supports_cleanup=True,
        provider_chain=(
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.NATIVE_PROCESS,
        ),
        metadata={
            "binary": python_binary,
            "raw_execution": True,
        },
    )
