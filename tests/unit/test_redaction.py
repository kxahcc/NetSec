from agent.core.redaction import redact_secrets, redact_text, strip_ansi_control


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


def test_strip_ansi_control_removes_real_escaped_and_orphan_fragments() -> None:
    text = (
        "\x1b[1m\x1b[38;2;0;255;0mRUSTSCAN\x1b[0m "
        "b'\\x1b[31mERR\\x1b[0m' "
        "[1m[38;2;0;255;0mLEFTOVER[0m"
    )

    cleaned = strip_ansi_control(text)

    assert "\x1b" not in cleaned
    assert "\\x1b" not in cleaned
    assert "[1m" not in cleaned
    assert "[38;2;0;255;0m" not in cleaned
    assert "RUSTSCAN" in cleaned
    assert "ERR" in cleaned
    assert "LEFTOVER" in cleaned
