"""Unit tests for SigilFIM filesystem scanner."""

from pathlib import Path

import pytest

from sigilfim.exceptions import StorageError
from sigilfim.scanner import scan_directory


def test_scan_directory_collects_nested_files_and_applies_excludes(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text("print('ok')", encoding="utf-8")
    sub = tmp_path / "nested"
    sub.mkdir()
    (sub / "config.toml").write_text("debug = false", encoding="utf-8")

    # Should be excluded by default
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/main", encoding="utf-8")
    (tmp_path / "cache.pyc").write_bytes(b"\x00\x01")

    records = scan_directory(tmp_path)
    assert list(records.keys()) == ["app.py", "nested/config.toml"]
    assert records["app.py"].sha256 is not None
    assert len(records["app.py"].sha256) == 64
    assert records["app.py"].is_symlink is False


def test_scan_directory_records_symlinks_without_following(tmp_path: Path) -> None:
    """Verify symlink loops do not crash the scanner (DoS protection)."""
    target = tmp_path / "real.txt"
    target.write_text("hello", encoding="utf-8")

    file_link = tmp_path / "link.txt"
    file_link.symlink_to(target)

    # Create a circular directory symlink pointing back to root
    loop_link = tmp_path / "loop_dir"
    loop_link.symlink_to(tmp_path)

    records = scan_directory(tmp_path)
    assert "link.txt" in records
    assert records["link.txt"].is_symlink is True
    assert records["link.txt"].sha256 is None
    assert records["link.txt"].symlink_target == str(target)

    assert "loop_dir" in records
    assert records["loop_dir"].is_symlink is True


def test_scan_directory_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="does not exist"):
        scan_directory(tmp_path / "missing")


def test_scan_directory_file_instead_of_dir_raises(tmp_path: Path) -> None:
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("x", encoding="utf-8")
    with pytest.raises(StorageError, match="not a directory"):
        scan_directory(file_path)
