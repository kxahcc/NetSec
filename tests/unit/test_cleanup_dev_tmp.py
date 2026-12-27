from __future__ import annotations

import os
import time
from pathlib import Path

from scripts.cleanup_dev_tmp import cleanup_temp, main


def _age(path: Path, seconds: int) -> None:
    timestamp = time.time() - seconds
    os.utime(path, (timestamp, timestamp))


def test_cleanup_is_dry_run_then_only_removes_old_generated_artifacts(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    system = tmp_path / "system-temp"
    root.mkdir()
    system.mkdir()

    old_pytest = root / ".pytest-tmp-old"
    old_pytest.mkdir()
    (old_pytest / "case.log").write_text("old", encoding="utf-8")
    recent_pytest = root / ".pytest-tmp-recent"
    recent_pytest.mkdir()
    (recent_pytest / "case.log").write_text("new", encoding="utf-8")
    shared_pytest = root / ".pytest-tmp"
    shared_pytest.mkdir()
    (shared_pytest / "old.log").write_text("old", encoding="utf-8")

    old_tmp = root / ".tmp" / "old-artifact.bin"
    old_tmp.parent.mkdir()
    old_tmp.write_bytes(b"old")
    recent_tmp = root / ".tmp" / "recent-artifact.bin"
    recent_tmp.write_bytes(b"new")

    old_bundle = system / "netsec-v41-test.bundle"
    old_bundle.write_bytes(b"bundle-old")
    old_wordlist = system / "netsec-ffuf-wordlist-old.txt"
    old_wordlist.write_text("admin\n", encoding="utf-8")
    old_browser_log = system / "netsec-v41-browser.log"
    old_browser_log.write_text("old browser log\n", encoding="utf-8")
    recent_bundle = system / "netsec-recent.bundle"
    recent_bundle.write_bytes(b"bundle-new")
    old_sync_repo = system / "netsec-sync.git"
    old_sync_repo.mkdir()
    (old_sync_repo / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    keep_log = system / "netsec-control.log"
    keep_log.write_text("production log\n", encoding="utf-8")
    unrelated = system / "someone-else.tmp"
    unrelated.write_text("keep\n", encoding="utf-8")

    for path in (old_pytest, old_pytest / "case.log", shared_pytest, shared_pytest / "old.log", old_tmp, old_bundle, old_wordlist, old_browser_log, old_sync_repo, old_sync_repo / "HEAD", keep_log, unrelated):
        _age(path, 7200)
    for path in (recent_pytest, recent_pytest / "case.log", recent_tmp, recent_bundle):
        _age(path, 60)

    dry = cleanup_temp(root=root, system_temp=system, older_than_hours=1, dry_run=True)
    assert dry["dry_run"] is True
    assert dry["freed_bytes"] > 0
    assert old_bundle.exists() and old_pytest.exists() and old_tmp.exists()

    applied = cleanup_temp(root=root, system_temp=system, older_than_hours=1, dry_run=False)
    assert applied["errors"] == []
    assert not old_pytest.exists()
    assert not old_tmp.exists()
    assert not old_bundle.exists()
    assert not old_wordlist.exists()
    assert not old_browser_log.exists()
    assert not old_sync_repo.exists()
    assert not shared_pytest.exists()
    assert recent_pytest.exists() and recent_tmp.exists() and recent_bundle.exists()
    assert keep_log.exists() and unrelated.exists()


def test_cleanup_never_removes_runtime_output_or_external_corpora(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    protected_files = []
    for relative in ("runtime/state.sqlite3", "output/audit.json", "skills/demo.md", "knowledge/doc.md"):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("keep", encoding="utf-8")
        _age(path, 7200)
        protected_files.append(path)

    result = cleanup_temp(root=root, system_temp=root / "unused", older_than_hours=1, dry_run=False)
    assert result["entries"] == []
    assert all(path.exists() for path in protected_files)


def test_runtime_generated_cleanup_only_prunes_explicit_disposable_subdirs(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    runtime = root / "runtime"
    for subdir in (
        "config",
        "secrets",
        "state",
        "gates",
        "tmp",
        "diagnostics",
        "ui-audit",
        "ui-audit-old",
        "logs",
        "reports",
        "evidence",
    ):
        path = runtime / subdir
        path.mkdir(parents=True)
        (path / "item.txt").write_text(subdir, encoding="utf-8")
        _age(path, 7200)
        _age(path / "item.txt", 7200)

    without_flag = cleanup_temp(
        root=root,
        system_temp=root / "unused",
        older_than_hours=1,
        dry_run=False,
    )
    assert without_flag["entries"] == []
    assert (runtime / "gates").exists()

    with_generated = cleanup_temp(
        root=root,
        system_temp=root / "unused",
        older_than_hours=1,
        dry_run=False,
        runtime_generated=True,
    )
    assert with_generated["errors"] == []
    for removed in ("gates", "tmp", "diagnostics", "ui-audit", "ui-audit-old"):
        assert not (runtime / removed).exists(), removed
    for preserved in ("config", "secrets", "state", "logs", "reports", "evidence"):
        assert (runtime / preserved).exists(), preserved


def test_cli_no_system_temp_does_not_scan_the_default_temp_root(
    tmp_path: Path,
    monkeypatch,
) -> None:
    root = tmp_path / "repo"
    system = tmp_path / "system-temp"
    root.mkdir()
    system.mkdir()
    bundle = system / "netsec-cli-no-system-temp.bundle"
    bundle.write_bytes(b"must-stay")
    _age(bundle, 7200)

    monkeypatch.setattr(
        "scripts.cleanup_dev_tmp.tempfile.gettempdir",
        lambda: str(system),
    )
    exit_code = main(
        [
            "--root",
            str(root),
            "--no-system-temp",
            "--older-than-hours",
            "0",
            "--apply",
        ]
    )

    assert exit_code == 0
    assert bundle.exists()
