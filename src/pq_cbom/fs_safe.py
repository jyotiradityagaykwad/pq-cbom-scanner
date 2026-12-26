"""Safe filesystem traversal, sanitization, and atomic non-symlink writes."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Iterator, Set

_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

SKIP_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
}


def sanitize_text(val: object, max_len: int = 200) -> str:
    """Strip ASCII control, ANSI escape, and Unicode bidi characters."""
    s = val if isinstance(val, str) else str(val)
    return _CTRL_BIDI_RE.sub("", s).strip()[:max_len]


def is_reparse_or_symlink(path: Path) -> bool:
    """Detect POSIX symlinks AND Windows NTFS junctions / reparse points."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR:
        return True
    return False


def iter_safe_files(root: Path, max_files: int = 10_000) -> Iterator[Path]:
    """Walk `root` safely without following symlinks or Windows junctions."""
    root_res = root.resolve()
    if not root_res.exists() or not root_res.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root}")
    if is_reparse_or_symlink(root):
        raise ValueError(f"Refusing to traverse symlink/reparse root: {root}")

    count = 0
    for dirpath, dirnames, filenames in os.walk(root_res, topdown=True, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not is_reparse_or_symlink(dp / d)
        )
        for fname in sorted(filenames):
            p = dp / fname
            if is_reparse_or_symlink(p):
                continue
            try:
                p.resolve().relative_to(root_res)
            except (ValueError, RuntimeError, OSError):
                continue
            yield p
            count += 1
            if count >= max_files:
                return


def read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Open regular file safely (no symlinks) and read up to `max_bytes`."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds size cap ({max_bytes:,} B): {path}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File grew beyond size cap ({max_bytes:,} B): {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def atomic_write_text(path: Path, text: str, force: bool = False) -> None:
    """Write UTF-8 text atomically via temp file + fsync + os.replace; refuse symlinks."""
    if path.is_symlink():
        raise FileExistsError(f"Refusing to write through symlink: {path}")
    if path.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing file (pass --force): {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o644)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write returned 0 bytes")
            written += n
        try:
            os.fsync(fd)
        except OSError:
            pass
    except BaseException:
        os.close(fd)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    os.replace(tmp, path)
