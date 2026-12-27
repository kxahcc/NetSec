# Release Branching and Versioning

NetSec keeps development branches and stable release branches separate. Stable
refs never receive direct development commits.

## Branch ownership

| Stable ref | Source of truth | Sync method | Notes |
| --- | --- | --- | --- |
| `release/v1` | separate `netsec_v1` repository `master` | manual, historical snapshot only | Preserves the independent V1 history; do not merge it into V3 history |
| `release/v2` | `dev/v2-development` | `scripts/sync_release_branch.py --version v2` | V2 is stable and generally frozen |
| `release/v2.5` | `phase-r/v2` | `scripts/sync_release_branch.py --version v2.5` | V2.5 is stable and generally frozen |
| `release/v3` | `feat/runtime-v3-capability-expansion` | `scripts/sync_release_branch.py --version v3` | Current active product line |
| `main` | latest stable release | same V3 synchronization command | Always points to the newest stable version line |

The synchronization helper is a dry-run by default:

```bash
python scripts/sync_release_branch.py --version v3
python scripts/sync_release_branch.py --version v3 --apply
```

It requires a clean worktree, fetches the remote, accepts only fast-forward
updates, and refuses diverged release branches. It never force-pushes, rewrites
history, creates tags, or moves tags.

V1 was imported from the independent `netsec_v1` repository. Its Git history is
intentionally unrelated to `main`; future V1 hotfixes, if any, are pushed
manually from that repository after the same verification standard.

## Release gates

A development branch may be synchronized only after its release gates pass.
GitHub Actions runs the full release regression gate and holdout gate on pull
requests and pushes to `main`, `release/v2`, `release/v2.5` and `release/v3`,
and on `v*` tags through
`.github/workflows/runtime-v3-release-gate.yml`.

Recommended repository rules:

- protect `main` and `release/v*` from deletion and force pushes;
- require the Runtime V3 release gate before merging or pushing to protected refs;
- restrict direct development to feature/development branches;
- protect release tags (`v*`) from moving or deletion.

## Tags and GitHub Releases

- Stable branches are moving pointers to the latest approved snapshot.
- Annotated tags are immutable release anchors and must never be moved.
- GitHub Releases are created only after a version is finally accepted.

Current canonical baselines:

| Tag | Stable branch | Meaning |
| --- | --- | --- |
| `v1.0.0` | `release/v1` | Imported independent V1 stable snapshot |
| `v2.0.0` | `release/v2` | V2 stable snapshot |
| `v2.5.0` | `release/v2.5` | V2.5 stable snapshot |
| `v3.0.0-rc.1` | `release/v3` / `main` | V3 pre-release anchor; a final `v3.0.0` release is created only after V3 closure |

Historical tags such as `v1-final-20260822` and `v2-stable-*` remain untouched.
