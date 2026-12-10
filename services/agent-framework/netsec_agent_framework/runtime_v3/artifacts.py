from __future__ import annotations

import hashlib
import re
from pathlib import Path

from netsec_runtime_v3_contracts import ArtifactRef


class ArtifactStore:
    """Content-addressed local artifact store with safe opaque URIs."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        content: bytes,
        *,
        media_type: str,
        summary: str,
    ) -> ArtifactRef:
        digest = hashlib.sha256(content).hexdigest()
        path = self.root / digest
        if not path.exists():
            path.write_bytes(content)
        return ArtifactRef(
            artifact_id=f"artifact-{digest[:24]}",
            uri=f"artifact://{digest}",
            sha256=digest,
            media_type=media_type,
            size=len(content),
            summary=summary,
        )

    def read(self, artifact: ArtifactRef) -> bytes:
        digest = artifact.uri.removeprefix("artifact://")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("unsafe artifact URI")
        path = self.root / digest
        if not path.is_file():
            raise FileNotFoundError(path)
        return path.read_bytes()
