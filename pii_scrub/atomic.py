"""Write a file whole or not at all.

A crash or a full disk in the middle of a write must not leave half a mapping (the real
values it holds would be lost) or half of Claude Code's settings. The data goes to a
temporary file in the same folder, is flushed to disk, then renamed over the target in
one step.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path


def write(path: str | Path, data: str | bytes, mode: int | None = None) -> None:
    """Replace `path` with `data` (text is written as UTF-8).

    `mode` sets the permissions (0o600 for a file only its owner may read); without it an
    existing file keeps its own, and a new one gets the usual ones. A symlink is followed,
    so a linked settings file stays linked.
    """
    path = Path(os.path.realpath(path))
    if isinstance(data, str):
        data = data.encode("utf-8")
    keep = mode
    if keep is None and path.exists():
        keep = path.stat().st_mode & 0o7777
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if mode else 0o666)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if keep is not None:
            try:
                os.chmod(tmp, keep)
            except OSError:
                pass  # best effort (e.g. filesystems without POSIX permissions)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
