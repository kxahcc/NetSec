from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from agent.harness.runtime_guidance import append_operational_guidance  # noqa: E402
from agent.harness.workspace_layout import (  # noqa: E402
    WORKSPACE_DIRECTORIES,
    prepare_workspace_layout,
)
from agent.runtime.text_safety import readable_excerpt  # noqa: E402
from agent.tools.capability_output_files import capability_output_path  # noqa: E402
from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402


def test_capability_output_path_is_semantic_deterministic_and_not_random(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    arguments = {"binary_path": "work/challenge.elf", "address": "0x401000"}
    first = capability_output_path(
        workspace,
        "reverse.ghidra.decompile",
        arguments,
        suffix=".txt",
        label="decompile-output",
    )
    second = capability_output_path(
        workspace,
        "reverse.ghidra.decompile",
        arguments,
        suffix=".txt",
        label="decompile-output",
    )
    relative = first.relative_to(workspace).as_posix()
    assert first == second
    assert relative.startswith("artifacts/reverse/ghidra-decompile/")
    assert re.fullmatch(r"decompile-output-[0-9a-f]{12}\.txt", first.name)
    assert "uuid" not in relative.lower()


def test_workspace_layout_and_guidance_share_one_directory_contract(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    created = prepare_workspace_layout(workspace)
    assert created == WORKSPACE_DIRECTORIES
    assert WORKSPACE_DIRECTORIES == ("inputs", "work", "artifacts", "reports")
    for directory in WORKSPACE_DIRECTORIES:
        assert (workspace / directory).is_dir()
        assert not (workspace / directory).is_symlink()

    guidance = append_operational_guidance(
        (),
        task=TaskSpec(
            task_id="task-layout-guidance",
            objective="Organize workspace outputs.",
            task_type="whitebox",
        ),
        recent=(),
    )
    joined = "\n".join(guidance)
    for directory in ("inputs/", "work/", "artifacts/", "reports/"):
        assert directory in joined
    assert "kebab-case" in joined
    assert "task-package" in joined


def test_readable_excerpt_removes_byte_reprs_and_large_encoded_blocks() -> None:
    encoded = "A" * 900
    raw = (
        "b'"
        + encoded
        + "\\nfrom Crypto.Cipher import AES\\nprint(flag)\\n'"
    )
    excerpt = readable_excerpt(raw, limit=320)
    assert len(excerpt) <= 320
    assert "b'" not in excerpt
    assert "A" * 200 not in excerpt
    assert "[encoded data omitted]" in excerpt or "from Crypto.Cipher import AES" in excerpt
    inline = "rc=0 err=b'' out=b'HTB\\xbbw3lL\\x0b\\x0b' plaintext b'[REDACTED]'"
    inline_excerpt = readable_excerpt(inline, limit=320)
    assert "b'" not in inline_excerpt
    assert "\\x" not in inline_excerpt
    assert "[binary data omitted]" in inline_excerpt
    assert "[REDACTED]" in inline_excerpt
    listing = (
        "total 1024\n"
        "drwxrwxr-x 6 1000 1000 4096 Dec 28 23:40 .\n"
        "drwxr-xr-x 1 root root 4096 Dec 28 23:40 ..\n"
        "-rw-r--r-- 1 root root 12 Dec 28 23:40 foo.txt\n"
    )
    assert readable_excerpt(listing, limit=320) == "directory listing: foo.txt"
    collapsed_listing = (
        "total 1024 · drwxrwxr-x 6 1000 1000 4096 Dec 28 23:40 . · "
        "drwxr-xr-x 1 root root 4096 Dec 28 23:40 .. · "
        "-rw-r--r-- 1 root root 12 Dec 28 23:40 bar.txt · +60 lines"
    )
    assert readable_excerpt(collapsed_listing, limit=320) == (
        "directory listing: bar.txt"
    )
    assert readable_excerpt("HTTP 200", limit=320) == "HTTP 200"
