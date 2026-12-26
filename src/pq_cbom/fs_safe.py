"""Safe filesystem traversal, full ANSI/control sanitization, and atomic writes."""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Iterator, Set

# Strip full ANSI CSI and OSC escape sequences BEFORE stripping bare control/bidi chars
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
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
    """Strip ANSI CSI/OSC escapes, ASCII control chars, and Unicode bidi overrides."""
    s = val if isinstance(val, str) else str(val)
    s = _ANSI_OSC_RE.sub("", s)
    s = _ANSI_CSI_RE.sub("", s)
    s = _CTRL_BIDI_RE.sub("", s)
    return s.strip()[:max_len]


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
    """Walk `root` safely without following symlinks or Windows NTFS junctions."""
    if is_reparse_or_symlink(root):
        raise ValueError(f"Refusing to traverse symlink/reparse root: {root}")
    root_res = root.resolve()
    if not root_res.exists() or not root_res.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root}")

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
    """Open a regular non-symlink file safely and read up to `max_bytes`."""
    if is_reparse_or_symlink(path):
        raise ValueError(f"Refusing to read symlink/reparse point: {path}")
    l_st = os.lstat(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        if l_st.st_ino and st.st_ino and (l_st.st_dev, l_st.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError(f"File swapped during open (TOCTOU): {path}")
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


def atomic_write_text(path: Path, text: str, force: bool = False, mode: int = 0o600) -> None:
    """Write UTF-8 text atomically via unpredictable temp file + fsync + replace; refuse symlinks."""
    if path.exists() and is_reparse_or_symlink(path):
        raise FileExistsError(f"Refusing to write through symlink/reparse point: {path}")
    if path.is_symlink():
        raise FileExistsError(f"Refusing to write through symlink: {path}")
    if path.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing file (pass --force): {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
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
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
