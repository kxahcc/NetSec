#!/usr/bin/env python3
"""Guarded fast-forward synchronization from development branches to release branches."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class ReleaseRoute:
    version: str
    source: str
    target: str
    updates_main: bool = False


RELEASE_ROUTES: tuple[ReleaseRoute, ...] = (
    ReleaseRoute("v2", "dev/v2-development", "release/v2"),
    ReleaseRoute("v2.5", "phase-r/v2", "release/v2.5"),
    ReleaseRoute(
        "v3",
        "feat/runtime-v3-capability-expansion",
        "release/v3",
        updates_main=True,
    ),
)


@dataclass(frozen=True)
class BranchSync:
    version: str
    source: str
    source_commit: str
    target: str
    target_commit: str
    action: str
    reason: str = ""


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return completed


def _commit(root: Path, ref: str) -> str:
    completed = _git(root, "rev-parse", "--verify", "--quiet", ref, check=False)
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    completed = _git(
        root,
        "merge-base",
        "--is-ancestor",
        ancestor,
        descendant,
        check=False,
    )
    return completed.returncode == 0


def select_routes(versions: list[str]) -> list[ReleaseRoute]:
    selected = [item for item in versions if item != "all"]
    if "all" in versions or not selected:
        return list(RELEASE_ROUTES)
    by_version = {route.version: route for route in RELEASE_ROUTES}
    unknown = sorted(set(selected) - set(by_version))
    if unknown:
        raise ValueError("unknown release versions: " + ", ".join(unknown))
    return [by_version[version] for version in selected]


def plan_sync(
    root: Path = ROOT,
    *,
    remote: str = "origin",
    versions: list[str] | None = None,
) -> list[BranchSync]:
    root = root.resolve()
    if _git(root, "status", "--porcelain", "--untracked-files=normal").stdout.strip():
        raise RuntimeError("refusing to plan release synchronization from a dirty worktree")
    _git(root, "fetch", remote, "--prune", "--tags")
    plans: list[BranchSync] = []
    for route in select_routes(versions or ["all"]):
        source_ref = f"refs/remotes/{remote}/{route.source}"
        source_commit = _commit(root, source_ref)
        if not source_commit:
            plans.append(
                BranchSync(
                    route.version,
                    route.source,
                    "",
                    route.target,
                    "",
                    "blocked",
                    "source branch is missing",
                )
            )
            continue
        targets = [route.target]
        if route.updates_main:
            targets.append("main")
        for target in targets:
            target_ref = f"refs/remotes/{remote}/{target}"
            target_commit = _commit(root, target_ref)
            if not target_commit:
                action = "blocked"
                reason = "target branch is missing; create it deliberately first"
            elif target_commit == source_commit:
                action = "up_to_date"
                reason = ""
            elif _is_ancestor(root, target_commit, source_commit):
                action = "fast_forward"
                reason = ""
            else:
                action = "blocked"
                reason = "target is not an ancestor of source; refusing non-fast-forward sync"
            plans.append(
                BranchSync(
                    route.version,
                    route.source,
                    source_commit,
                    target,
                    target_commit,
                    action,
                    reason,
                )
            )
    return plans


def apply_sync(root: Path, plans: list[BranchSync], *, remote: str = "origin") -> None:
    blocked = [plan for plan in plans if plan.action == "blocked"]
    if blocked:
        details = "; ".join(f"{plan.target}: {plan.reason}" for plan in blocked)
        raise RuntimeError("release synchronization blocked: " + details)
    for plan in plans:
        if plan.action != "fast_forward":
            continue
        _git(
            root,
            "push",
            remote,
            f"{plan.source}:refs/heads/{plan.target}",
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--remote", default="origin")
    parser.add_argument(
        "--version",
        action="append",
        choices=("all", *(route.version for route in RELEASE_ROUTES)),
        default=[],
        help="Release version to synchronize (repeatable; default: all)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Push fast-forward updates; without this flag the command is a dry-run.",
    )
    args = parser.parse_args(argv)
    try:
        plans = plan_sync(
            args.root,
            remote=args.remote,
            versions=list(args.version or ["all"]),
        )
        if args.apply:
            apply_sync(args.root, plans, remote=args.remote)
    except (RuntimeError, ValueError) as exc:
        print(f"sync_release_branch: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "schema_version": "netsec.release_branch_sync/1",
                "mode": "apply" if args.apply else "dry_run",
                "remote": args.remote,
                "plans": [asdict(plan) for plan in plans],
                "passed": not any(plan.action == "blocked" for plan in plans),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if not any(plan.action == "blocked" for plan in plans) else 2


if __name__ == "__main__":
    raise SystemExit(main())
