from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_worker_pool_systemd_service_uses_sigint_and_wrapper() -> None:
    service = (REPO_ROOT / "deploy" / "systemd" / "netsec-v2-worker-pool@.service").read_text(encoding="utf-8")

    assert "ExecStart=/usr/bin/env bash %h/netsec/deploy/scripts/kali/run-worker-pool-service.sh %i" in service
    assert "KillSignal=SIGINT" in service
    assert "Restart=on-failure" in service
    assert "EnvironmentFile=-%h/.config/netsec-agent/v2-worker-pool/%i.env" in service


def test_worker_pool_service_wrapper_runs_safe_runner_forever_with_heartbeat() -> None:
    wrapper = (REPO_ROOT / "deploy" / "scripts" / "kali" / "run-worker-pool-service.sh").read_text(encoding="utf-8")

    assert "--worker-pool-run" in wrapper
    assert "--worker-pool-max-ticks 0" in wrapper
    assert "--worker-pool-continue-on-skip" in wrapper
    assert "--worker-pool-disable-heartbeat" in wrapper
    assert "host-runs" not in wrapper
    assert "--execute" not in wrapper
    assert "rce_confirm" not in wrapper


def test_worker_pool_user_service_installer_does_not_start_without_flag() -> None:
    installer = (REPO_ROOT / "deploy" / "scripts" / "kali" / "install-worker-pool-user-service.sh").read_text(
        encoding="utf-8"
    )

    assert "--enable-now" in installer
    assert 'if [[ "$ENABLE_NOW" == "1" ]]' in installer
    assert "systemctl --user enable --now" in installer
    assert "systemctl --user daemon-reload" in installer
    assert "Worker Pool Control -> External runners" in installer


def test_worker_pool_service_preflight_script_is_read_only() -> None:
    checker = (REPO_ROOT / "deploy" / "scripts" / "kali" / "check-worker-pool-service.sh").read_text(
        encoding="utf-8"
    )

    assert "--worker-pool-preflight" in checker
    assert "--worker-pool-preflight-repo" in checker
    assert "--worker-pool-preflight-python" in checker
    assert "--worker-pool-require-online-runner" in checker
    assert "--worker-pool-run " not in checker
    assert "systemctl --user start" not in checker
    assert "systemctl --user enable" not in checker
    assert "agent-runtime/worker-pool:tick" not in checker
