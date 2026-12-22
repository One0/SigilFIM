"""Unit tests for SigilFIM cryptographic primitives (SHA-256 & Ed25519)."""

import hashlib
from pathlib import Path

import pytest

from sigilfim.crypto import (
    HASH_CHUNK_SIZE,
    generate_keypair,
    get_public_key_fingerprint,
    hash_file_sha256,
    load_private_key,
    load_public_key,
    sign_bytes,
    verify_bytes,
)
from sigilfim.exceptions import CryptoError


def test_hash_file_sha256_empty_file(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")
    expected = hashlib.sha256(b"").hexdigest()
    assert hash_file_sha256(empty_file) == expected


def test_hash_file_sha256_multi_chunk_file(tmp_path: Path) -> None:
    """Ensure streaming hash matches stdlib for files larger than HASH_CHUNK_SIZE."""
    payload = b"SigilFIM" * (HASH_CHUNK_SIZE // 4)
    large_file = tmp_path / "large.bin"
    large_file.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert hash_file_sha256(large_file) == expected


def test_hash_file_sha256_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(CryptoError):
        hash_file_sha256(tmp_path / "does_not_exist.txt")


def test_keygen_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "private.pem"
    pub_path = tmp_path / "public.pem"

    fingerprint = generate_keypair(priv_path, pub_path)
    assert fingerprint.startswith("SHA256:")
    assert priv_path.exists()
    assert pub_path.exists()

    private_key = load_private_key(priv_path)
    public_key = load_public_key(pub_path)
    assert get_public_key_fingerprint(public_key) == fingerprint

    message = b'{"files":{},"schema_version":"1.0"}'
    signature = sign_bytes(message, private_key)
    assert len(signature) == 64

    # Must not raise for valid signature
    verify_bytes(message, signature, public_key)


def test_generate_keypair_refuses_overwrite_by_default(tmp_path: Path) -> None:
    priv_path = tmp_path / "private.pem"
    pub_path = tmp_path / "public.pem"
    generate_keypair(priv_path, pub_path)

    with pytest.raises(CryptoError, match="already exists"):
        generate_keypair(priv_path, pub_path, overwrite=False)
