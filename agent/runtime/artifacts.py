from __future__ import annotations

import hashlib
import os
import re
import tempfile
from threading import RLock
from pathlib import Path

from netsec_runtime_v3_contracts import ArtifactRef


def _native_path(path: Path) -> str:
    """Return an extended Windows path so MAX_PATH does not break durable writes."""

    value = os.path.abspath(os.fspath(path))
    if os.name != "nt" or value.startswith("\\\\?\\"):
        return value
    if value.startswith("\\\\"):
        return "\\\\?\\UNC\\" + value[2:]
    return "\\\\?\\" + value


class ArtifactStore:
    """Content-addressed local artifact store with safe opaque URIs."""

    def __init__(
        self,
        root: str | Path,
        *,
        read_only: bool = False,
    ) -> None:
        self.root = Path(root).resolve()
        self.read_only = bool(read_only)
        if not self.read_only:
            os.makedirs(_native_path(self.root), exist_ok=True)
        self._lock = RLock()

    def write(
        self,
        content: bytes,
        *,
        media_type: str,
        summary: str,
    ) -> ArtifactRef:
        if self.read_only:
            raise IOError("read-only artifact store cannot write")
        digest = hashlib.sha256(content).hexdigest()
        path = self.root / digest
        native_path = _native_path(path)
        with self._lock:
            if path.is_symlink() or os.path.islink(native_path):
                raise IOError("artifact store path must not be a symbolic link")
            if not os.path.exists(native_path):
                fd, temporary = tempfile.mkstemp(
                    prefix=".artifact-",
                    dir=_native_path(self.root),
                )
                try:
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(content)
                        stream.flush()
                        os.fsync(stream.fileno())
                    try:
                        os.replace(temporary, native_path)
                    except OSError:
                        # Another writer may have committed the same
                        # content-addressed object between exists() and
                        # replace().  Verify it through readback below.
                        if not os.path.exists(native_path):
                            raise
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
        with open(native_path, "rb") as stream:
            durable = stream.read()
        if path.is_symlink() or os.path.islink(native_path):
            raise IOError("artifact store path must not be a symbolic link")
        if hashlib.sha256(durable).hexdigest() != digest or len(durable) != len(content):
            raise IOError("artifact readback verification failed")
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
        if artifact.artifact_id != f"artifact-{digest[:24]}":
            raise ValueError("artifact identity does not match content digest")
        path = self.root / digest
        native_path = _native_path(path)
        if path.is_symlink() or os.path.islink(native_path):
            raise ValueError("artifact path is not a regular content-addressed file")
        if not os.path.isfile(native_path):
            raise FileNotFoundError(path)
        expected_size = int(artifact.size)
        if expected_size < 0:
            raise ValueError("artifact integrity verification failed")
        with open(native_path, "rb") as stream:
            content = stream.read(expected_size + 1)
        actual = hashlib.sha256(content).hexdigest()
        expected_sha256 = artifact.sha256 or digest
        if (
            actual != digest
            or expected_sha256 != digest
            or len(content) != expected_size
        ):
            raise ValueError("artifact integrity verification failed")
        return content
