from __future__ import annotations

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


def export_run_bundle(run_dir: str | Path, *, output_path: str | Path | None = None) -> Path:
    source = Path(run_dir)
    if not source.exists() or not source.is_dir():
        raise FileNotFoundError(f"Run directory not found: {source}")
    destination = Path(output_path) if output_path else source.with_suffix(".zip")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(destination, "w", compression=ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*")):
            if path.is_dir():
                continue
            archive.write(path, arcname=str(path.relative_to(source.parent)))
    return destination
