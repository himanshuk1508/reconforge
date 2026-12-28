"""Atomic report file output with restrictive permissions."""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

from reconforge.core.errors import ReportError


def write_atomic(
    path: Path,
    content: str,
    *,
    force: bool = False,
    mode: int = 0o600,
) -> Path:
    """Write ``content`` to ``path`` atomically as UTF-8 with owner-only mode.

    The temp file is created in the destination directory so ``os.replace`` is
    atomic on POSIX filesystems. Existing files require ``force=True``.
    """

    target = Path(path)
    if target.exists() and not force:
        raise ReportError(
            f"report output already exists: {target}",
            detail="pass --force to overwrite the existing file",
        )
    if target.exists() and target.is_dir():
        raise ReportError(f"report output path is a directory: {target}")

    parent = target.parent
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise ReportError(f"cannot create report directory: {parent}", detail=str(exc)) from exc

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(parent),
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            tmp_path.chmod(mode)
        tmp_path.replace(target)
        tmp_path = None
    except OSError as exc:
        raise ReportError(f"cannot write report: {target}", detail=str(exc)) from exc
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
    return target
