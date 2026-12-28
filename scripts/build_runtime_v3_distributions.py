#!/usr/bin/env python3
"""Build the independent Runtime V3 wheel distributions from this monorepo."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROJECTS = (
    ("runtime-core", "packages/runtime-core"),
    ("capabilities", "packages/capabilities"),
    ("execution", "packages/execution"),
    ("web-intel", "packages/web-intel"),
    ("skills", "packages/skills"),
    ("knowledge", "packages/knowledge"),
    ("control-plane", "packages/control-plane"),
    ("cli", "packages/cli"),
)


def build_distributions(output: Path) -> list[str]:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built: list[str] = []
    for name, relative in PROJECTS:
        project = ROOT / relative
        if not (project / "pyproject.toml").is_file():
            raise RuntimeError(f"distribution project is missing: {relative}")
        if name == "control-plane" and not (
            ROOT / "apps" / "web" / "dist" / "index.html"
        ).is_file():
            raise RuntimeError(
                "control-plane wheel requires a built Web console; run "
                "`npm --prefix apps/web ci && npm --prefix apps/web run build` first"
            )
        project_name = tomllib.loads(
            (project / "pyproject.toml").read_text(encoding="utf-8")
        )["project"]["name"]
        wheel_prefix = re.sub(r"[-_.]+", "_", project_name).lower()
        for old in output.glob(f"{wheel_prefix}-*.whl"):
            old.unlink()
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--no-deps",
                "--no-cache-dir",
                "--no-build-isolation",
                "--wheel-dir",
                str(output),
                str(project),
            ],
            cwd=ROOT,
            check=True,
        )
        for generated in (project / "build", *project.glob("*.egg-info")):
            if generated.is_dir():
                shutil.rmtree(generated)
        matched = sorted(output.glob(f"{wheel_prefix}-*.whl"))
        if not matched:
            raise RuntimeError(f"wheel was not produced for {name}")
        built.append(str(matched[-1]))
    return built


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / ".tmp" / "wheels",
        help="Directory that receives the independently built wheels",
    )
    args = parser.parse_args(argv)
    wheels = build_distributions(args.output)
    print(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_distribution_build/1",
                "wheel_count": len(wheels),
                "wheels": wheels,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
