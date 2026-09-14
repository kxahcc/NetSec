from agent.core.redaction import redact_secrets, redact_text


def test_redaction_preserves_budget_telemetry() -> None:
    payload = {
        "strategy": "three_layer_five_pass_runtime_compaction",
        "token_budget": 65536,
        "estimated_tokens_before": 1200,
        "estimated_tokens_after": 800,
        "context_budget": {"token_budget": 4096},
    }

    assert redact_secrets(payload) == payload


def test_redaction_removes_secret_values_and_msf_tokens() -> None:
    redacted = redact_secrets(
        {
            "auth_token": "sk-example-secret",
            "api_key": "sk-second-secret",
            "token": "TEMPQqTibhxigtoD7gjZkjrpPVfizQD6",
            "notes": "Authorization: Bearer abcdefghijklmnop and token: TEMPQqTibhxigtoD7gjZkjrpPVfizQD6",
        }
    )

    assert redacted["auth_token"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert "TEMPQq" not in redacted["notes"]
    assert "Bearer [REDACTED]" in redacted["notes"]


def test_redact_text_handles_python_bytes_token_repr() -> None:
    text = "Metasploit RPC login failed: {b'result': b'success', b'token': b'TEMPQqTibhxigtoD7gjZkjrpPVfizQD6'}"

    redacted = redact_text(text)

    assert "TEMPQq" not in redacted
    assert "b'token': b'[REDACTED]'" in redacted


def test_redaction_preserves_integrity_hashes_but_not_credential_hashes() -> None:
    redacted = redact_secrets(
        {
            "snapshot_hashes": {"config.json": "a" * 64},
            "artifact_hash": "sha256:" + "b" * 64,
            "tool_manifest_hashes": ["c" * 64],
            "tool_runtime_manifest_hash": "e" * 64,
            "content_sha256": "d" * 64,
            "password_hash": "credential-digest",
            "ntlm_hash": "sensitive-credential-material",
        }
    )

    assert redacted["snapshot_hashes"]["config.json"] == "a" * 64
    assert redacted["artifact_hash"].startswith("sha256:")
    assert redacted["tool_manifest_hashes"] == ["c" * 64]
    assert redacted["tool_runtime_manifest_hash"] == "e" * 64
    assert redacted["content_sha256"] == "d" * 64
    assert redacted["password_hash"] == "[REDACTED]"
    assert redacted["ntlm_hash"] == "[REDACTED]"


def test_redact_text_drops_session_cookie_values() -> None:
    """Session cookies travel inside commands and header dumps: values go away."""

    command = (
        "curl -s -H 'Cookie: PHPSESSID=abc123; security=low' "
        "-b \"PHPSESSID=abc123\" http://app.test/vulnerabilities/"
    )
    redacted = redact_text(command)
    assert "abc123" not in redacted
    assert "Cookie: [REDACTED]" in redacted

    headers = "Set-Cookie: PHPSESSID=abc123; path=/; HttpOnly"
    assert "abc123" not in redact_text(headers)
