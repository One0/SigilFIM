"""Unit tests for SigilFIM Pydantic data models."""

import pytest
from pydantic import ValidationError

from sigilfim.models import Baseline, ChangeType, FileRecord, Finding

VALID_HASH = "a" * 64


def test_file_record_valid() -> None:
    record = FileRecord(
        sha256=VALID_HASH,
        size_bytes=128,
        mode="0o644",
    )
    assert record.sha256 == VALID_HASH
    assert record.is_symlink is False


def test_file_record_rejects_invalid_sha256() -> None:
    with pytest.raises(ValidationError):
        FileRecord(sha256="not-a-valid-hash", size_bytes=10, mode="0o644")


def test_file_record_rejects_negative_size() -> None:
    with pytest.raises(ValidationError):
        FileRecord(sha256=VALID_HASH, size_bytes=-1, mode="0o644")


def test_baseline_and_finding_creation() -> None:
    record = FileRecord(sha256=VALID_HASH, size_bytes=42, mode="0o755")
    baseline = Baseline(root_path="/opt/sigilfim-demo", files={"app.py": record})
    finding = Finding(
        path="app.py",
        change_type=ChangeType.MODIFIED,
        expected=record,
        actual=record,
    )
    assert baseline.hash_algorithm == "sha256"
    assert finding.change_type == ChangeType.MODIFIED
