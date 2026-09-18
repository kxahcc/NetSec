"""Guard: no product code or config may carry knowledge of one specific target.

The system is built for real engagements; a test lab is only the practice case.
Anything that only holds for one particular product -- a module list, a
response string, a default credential, a fixed path table -- is a defect,
because it silently stops working on the next target.  The recorded acceptance
runs carried 29 such places; this scanner is what keeps them from coming back.

Usage (also runs as a pytest test, see ``test_lab_shape.py``)::

    python tests/guard/lab_shape_scan.py [--quiet]

Classification:

  FAIL  = inside product code/config, so it can affect a real run;
  WARN  = test fixture, the allowed per-engagement profile file, or a comment;
  ALLOW = the line carries ``# lab-shape-ok: <reason>`` (a generic word that
          happens to collide, e.g. an abbreviation or a tool's own id).

Exit code is 1 when FAIL > 0, so it works as a plain command too.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOTS = ("services", "agent", "configs", "apps/web/src")
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".venv",
    # Run data is not product code: an old run's tool output legitimately
    # mentions whatever target it was pointed at.
    "artifacts",
    "runtime",
    "state",
    "evidence",
    "logs",
    "output",
    "ref",
}
ALLOWED = {Path("configs/lab-module-profiles.yaml")}

# Shapes of one product: its module names, its own response strings, its default
# credentials and paths.  Extend this list only with a shape that is *specific
# to a target* -- generic protocol vocabulary does not belong here.
TOKENS = (
    "dvwa",
    "xss_r",
    "xss_s",
    "xss_d",
    "sqli_blind",
    "commandi",
    "weak_id",
    "create / reset database",
    "reset database",
    "password changed",
    "succesfully uploaded",
    "successfully uploaded",
    "first name",
    "surname",
    "no valid captcha",
    "welcome to damn",
    "security=low",
    "admin:password",
    "/vulnerabilities/",
    "/challenges/",
    "/modules/",
)

COMMENT_PREFIXES = ("#", "//", "*", "<!--", '"""', "'''")
IP_RE = re.compile(r"\b192\.168\.78\.\d{1,3}\b")
ALLOW_MARKER = "lab-shape-ok:"
SCANNED_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".yaml", ".yml", ".json", ".md"}

Record = tuple[str, int, str, str]


def _is_comment(line: str) -> bool:
    return line.strip().startswith(COMMENT_PREFIXES)


#: A shape has to appear as its own token, not inside a longer identifier.  The plain
#: substring scan flagged the *tool* id `dalfox_xss_scan` for containing `xss_s` -- a real
#: tool name is not one target's knowledge, and a guard that fails on it gets switched off
#: instead of read.  Word-boundary matching keeps the planted cases (`["sqli_blind","xss_r"]`)
#: firing while leaving identifiers alone.
_TOKEN_RE = {token: re.compile(rf"(?<![a-z0-9_]){re.escape(token)}(?![a-z0-9_])") for token in TOKENS}


def scan(root: Path) -> tuple[list[Record], list[Record], list[Record]]:
    fails: list[Record] = []
    warns: list[Record] = []
    allowed: list[Record] = []
    for base in ROOTS:
        base_path = root / base
        if not base_path.exists():
            continue
        for path in base_path.rglob("*"):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            rel = path.relative_to(root)
            if path.suffix.lower() not in SCANNED_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for number, line in enumerate(text.splitlines(), start=1):
                lowered = line.casefold()
                hit = next((token for token in TOKENS if _TOKEN_RE[token].search(lowered)), "")
                if not hit and IP_RE.search(line):
                    hit = "192.168.78.x"
                if not hit:
                    continue
                record = (str(rel), number, hit, line.strip()[:120])
                is_test_file = path.name.startswith("test_") or "tests" in rel.parts
                if ALLOW_MARKER in line:
                    allowed.append(record)
                elif rel in ALLOWED or is_test_file or _is_comment(line):
                    warns.append(record)
                else:
                    fails.append(record)
    return fails, warns, allowed


def main() -> None:
    root = Path.cwd()
    quiet = "--quiet" in sys.argv
    fails, warns, allowed = scan(root)
    if not quiet:
        for label, rows in (("FAIL", fails), ("WARN", warns), ("ALLOW", allowed)):
            for rel, number, token, line in rows:
                print(f"{label}  {rel}:{number}  [{token}]  {line}")
    print(f"\nFAIL={len(fails)}  WARN={len(warns)}  ALLOW={len(allowed)}")
    if fails:
        print(
            "FAIL means one target's knowledge reached product code or config: "
            "delete it, or prove it holds for every target."
        )
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    main()
