"""Recursive filesystem scanner for SigilFIM.

Architectural Note for New Contributors
---------------------------------------
This module ONLY reads the filesystem and builds a deterministic mapping of
`relative_posix_path -> FileRecord`. It does NOT know anything about Ed25519
signatures, baselines, or diffing.

Security Design Choices
-----------------------
1. We NEVER follow symbolic links (`follow_symlinks=False`).
   Why? An attacker could plant a symlink pointing to `/etc/shadow` (exfiltrating
   hashes outside the monitored directory) or create a circular symlink loop
   causing an infinite recursion Denial-of-Service (DoS). Instead, we record
   the symlink itself and its target string as metadata.
2. All paths are normalized to POSIX format (`/` separators) and sorted
   lexicographically so baselines are deterministic across runs.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from pathlib import Path

from sigilfim.crypto import hash_file_sha256
from sigilfim.exceptions import StorageError
from sigilfim.models import FileRecord

# Common noisy directories/files excluded by default.
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    "__pycache__",
    ".venv",
    ".DS_Store",
    "*.pyc",
)


def _is_excluded(rel_posix_path: str, name: str, patterns: tuple[str, ...]) -> bool:
    """Return True if a file/directory matches any exclusion glob pattern."""
    return any(
        fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel_posix_path, pattern)
        for pattern in patterns
    )


def scan_directory(
    root_path: Path,
    *,
    exclude_patterns: tuple[str, ...] = DEFAULT_EXCLUDES,
) -> dict[str, FileRecord]:
    """Recursively scan `root_path` and compute FileRecords for all entries.

    Args:
        root_path: Directory to scan. Must exist and be a directory.
        exclude_patterns: Glob patterns for file/directory names or relative
            paths to skip.

    Returns:
        Dictionary sorted by POSIX relative path -> immutable FileRecord.

    Raises:
        StorageError: If `root_path` does not exist, is not a directory,
            or cannot be traversed.
    """
    if not root_path.exists():
        raise StorageError(f"Target directory does not exist: '{root_path}'")
    if not root_path.is_dir():
        raise StorageError(f"Target path is not a directory: '{root_path}'")

    resolved_root = root_path.resolve()
    records: dict[str, FileRecord] = {}

    # os.walk(..., followlinks=False) guarantees we never recurse into symlinked dirs.
    for dirpath_str, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_dir = Path(dirpath_str)

        # Prune excluded subdirectories in-place so os.walk does not descend into them.
        # Sorting dirnames keeps traversal deterministic.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_full = current_dir / dirname
            rel_dir = dir_full.relative_to(resolved_root).as_posix()
            if _is_excluded(rel_dir, dirname, exclude_patterns):
                continue

            # If a subdirectory entry is actually a symlink, treat it as a symlink
            # entry rather than descending into it.
            if dir_full.is_symlink():
                records[rel_dir] = _build_record(dir_full)
            else:
                kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_full = current_dir / filename
            rel_file = file_full.relative_to(resolved_root).as_posix()
            if _is_excluded(rel_file, filename, exclude_patterns):
                continue
            records[rel_file] = _build_record(file_full)

    return dict(sorted(records.items()))


def _build_record(entry_path: Path) -> FileRecord:
    """Create a FileRecord for a single regular file or symbolic link."""
    try:
        # Use lstat() so we inspect the symlink itself, not its target.
        st = entry_path.lstat()
    except OSError as exc:
        raise StorageError(f"Unable to stat '{entry_path}': {exc}") from exc

    mode_str = oct(stat.S_IMODE(st.st_mode))

    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(entry_path)
        except OSError as exc:
            raise StorageError(f"Unable to read symlink '{entry_path}': {exc}") from exc
        return FileRecord(
            sha256=None,
            size_bytes=st.st_size,
            mode=mode_str,
            is_symlink=True,
            symlink_target=target,
        )

    digest = hash_file_sha256(entry_path)
    return FileRecord(
        sha256=digest,
        size_bytes=st.st_size,
        mode=mode_str,
        is_symlink=False,
        symlink_target=None,
    )
