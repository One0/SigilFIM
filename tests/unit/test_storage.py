"""Unit tests for canonical JSON storage and Fail-Closed signature loading."""

from pathlib import Path

import pytest

from sigilfim.crypto import generate_keypair, load_private_key, load_public_key
from sigilfim.exceptions import BaselineTamperedError, StorageError
from sigilfim.models import Baseline, FileRecord
from sigilfim.storage import (
    load_and_verify_baseline,
    save_signed_baseline,
    serialize_baseline,
)

HASH_A = "a" * 64


def test_save_and_load_signed_baseline_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    generate_keypair(priv_path, pub_path)

    baseline = Baseline(
        root_path="/opt/demo",
        files={"app.py": FileRecord(sha256=HASH_A, size_bytes=10, mode="0o644")},
    )
    baseline_path = tmp_path / "baseline.json"
    sig_path = save_signed_baseline(
        baseline, baseline_path, load_private_key(priv_path)
    )

    assert baseline_path.exists()
    assert sig_path.exists()

    loaded = load_and_verify_baseline(baseline_path, load_public_key(pub_path))
    assert loaded.files == baseline.files


def test_missing_signature_fails_closed(tmp_path: Path) -> None:
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    generate_keypair(priv_path, pub_path)

    baseline = Baseline(root_path="/opt/demo", files={})
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_bytes(serialize_baseline(baseline))

    with pytest.raises(BaselineTamperedError) as exc_info:
        load_and_verify_baseline(baseline_path, load_public_key(pub_path))
    assert exc_info.value.exit_code == 2


def test_missing_baseline_raises_storage_error(tmp_path: Path) -> None:
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    generate_keypair(priv_path, pub_path)

    with pytest.raises(StorageError):
        load_and_verify_baseline(tmp_path / "nope.json", load_public_key(pub_path))
