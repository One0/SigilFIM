"""Unit tests for the pure diff engine (`sigilfim.engine`)."""

from sigilfim.engine import compare_states
from sigilfim.models import ChangeType, FileRecord

HASH_A = "a" * 64
HASH_B = "b" * 64


def test_compare_states_clean() -> None:
    state = {"app.py": FileRecord(sha256=HASH_A, size_bytes=10, mode="0o644")}
    assert compare_states(state, state) == []


def test_compare_states_detects_all_change_types() -> None:
    baseline = {
        "modified.py": FileRecord(sha256=HASH_A, size_bytes=10, mode="0o644"),
        "chmod.sh": FileRecord(sha256=HASH_A, size_bytes=20, mode="0o644"),
        "deleted.txt": FileRecord(sha256=HASH_A, size_bytes=5, mode="0o644"),
    }
    current = {
        "modified.py": FileRecord(sha256=HASH_B, size_bytes=12, mode="0o644"),
        "chmod.sh": FileRecord(sha256=HASH_A, size_bytes=20, mode="0o755"),
        "added.txt": FileRecord(sha256=HASH_B, size_bytes=1, mode="0o644"),
    }

    findings = compare_states(baseline, current)
    by_path = {f.path: f.change_type for f in findings}

    assert by_path == {
        "added.txt": ChangeType.ADDED,
        "chmod.sh": ChangeType.METADATA_CHANGED,
        "deleted.txt": ChangeType.DELETED,
        "modified.py": ChangeType.MODIFIED,
    }
