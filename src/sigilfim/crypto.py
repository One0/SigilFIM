"""Cryptographic primitives for SigilFIM: SHA-256 hashing & Ed25519 signatures.

Architectural Note for New Contributors
---------------------------------------
This module intentionally has ZERO knowledge of CLI commands, directory walking,
or JSON formatting. It operates strictly on file paths, raw bytes, and PEM keys.
Keeping cryptography isolated makes it much easier to audit and unit-test.

Why Ed25519 instead of RSA or HMAC?
-----------------------------------
1. HMAC uses a shared secret key. If an attacker compromises the monitored host
   and reads that key, they can forge a valid HMAC for a tampered baseline.
2. Ed25519 is asymmetric: the private key stays OFFLINE (used only to sign),
   while only the public key is needed on the host (used only to verify).
3. Compared to RSA, Ed25519 produces tiny keys/signatures (64-byte signatures),
   is much faster, and avoids classic padding-oracle pitfalls.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sigilfim.exceptions import BaselineTamperedError, CryptoError

# Read files in 64 KiB chunks when hashing.
# Why? Reading an entire 2 GB file into RAM at once could crash the process
# (Out-Of-Memory). Streaming in fixed chunks keeps memory usage constant (~64 KB).
HASH_CHUNK_SIZE = 65_536


def hash_file_sha256(file_path: Path) -> str:
    """Compute the SHA-256 hex digest of a file using streaming I/O.

    Args:
        file_path: Path to the file to hash.

    Returns:
        64-character lowercase hexadecimal SHA-256 digest.

    Raises:
        CryptoError: If the file does not exist, is a directory, or cannot be read.
    """
    hasher = hashlib.sha256()
    try:
        with file_path.open("rb") as file_handle:
            while chunk := file_handle.read(HASH_CHUNK_SIZE):
                hasher.update(chunk)
    except OSError as exc:
        raise CryptoError(f"Unable to hash file '{file_path}': {exc}") from exc

    return hasher.hexdigest()


def generate_keypair(
    private_key_path: Path,
    public_key_path: Path,
    *,
    overwrite: bool = False,
) -> str:
    """Generate a new Ed25519 keypair and save both keys in PEM format.

    Security Note:
        The private key file is created with strict POSIX permissions (`0o600`,
        readable/writable only by the file owner) to minimize local exposure.

    Args:
        private_key_path: Destination path for the private key PEM file.
        public_key_path: Destination path for the public key PEM file.
        overwrite: If False (default), refuse to overwrite existing key files.

    Returns:
        Short SHA-256 fingerprint of the generated public key (for audit logs).

    Raises:
        CryptoError: If files already exist (and overwrite=False) or I/O fails.
    """
    if not overwrite:
        for existing in (private_key_path, public_key_path):
            if existing.exists():
                raise CryptoError(
                    f"Key file already exists: '{existing}'. "
                    "Pass overwrite=True to replace it."
                )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    try:
        private_key_path.parent.mkdir(parents=True, exist_ok=True)
        public_key_path.parent.mkdir(parents=True, exist_ok=True)

        # Write private key with 0o600 permissions atomically at creation time
        # (avoids a brief window where the file might be world-readable).
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(private_key_path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as priv_file:
                priv_file.write(private_pem)
        except Exception:
            # Ensure permissions stay restricted even on partial failure.
            os.chmod(private_key_path, 0o600)
            raise

        # Enforce 0o600 explicitly in case the file already existed (overwrite=True).
        os.chmod(private_key_path, 0o600)

        public_key_path.write_bytes(public_pem)
    except OSError as exc:
        raise CryptoError(f"Failed to write keypair files: {exc}") from exc

    return get_public_key_fingerprint(public_key)


def load_private_key(private_key_path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file.

    Raises:
        CryptoError: If the file cannot be read or is not a valid Ed25519 key.
    """
    try:
        raw_bytes = private_key_path.read_bytes()
        key = serialization.load_pem_private_key(raw_bytes, password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise CryptoError(
            f"Failed to load Ed25519 private key from '{private_key_path}': {exc}"
        ) from exc

    if not isinstance(key, Ed25519PrivateKey):
        raise CryptoError(
            f"Unsupported key type in '{private_key_path}'. Expected Ed25519."
        )
    return key


def load_public_key(public_key_path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file.

    Raises:
        CryptoError: If the file cannot be read or is not a valid Ed25519 key.
    """
    try:
        raw_bytes = public_key_path.read_bytes()
        key = serialization.load_pem_public_key(raw_bytes)
    except (OSError, ValueError, TypeError) as exc:
        raise CryptoError(
            f"Failed to load Ed25519 public key from '{public_key_path}': {exc}"
        ) from exc

    if not isinstance(key, Ed25519PublicKey):
        raise CryptoError(
            f"Unsupported key type in '{public_key_path}'. Expected Ed25519."
        )
    return key


def get_public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return a human-readable SHA-256 fingerprint of an Ed25519 public key.

    Example output: 'SHA256:9f86d081884c7d65'
    """
    raw_public = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    digest = hashlib.sha256(raw_public).hexdigest()[:16]
    return f"SHA256:{digest}"


def sign_bytes(data: bytes, private_key: Ed25519PrivateKey) -> bytes:
    """Sign raw bytes using an Ed25519 private key.

    Returns:
        64-byte raw Ed25519 digital signature.
    """
    return private_key.sign(data)


def verify_bytes(
    data: bytes,
    signature: bytes,
    public_key: Ed25519PublicKey,
) -> None:
    """Verify an Ed25519 signature over raw bytes (Fail-Closed).

    Raises:
        BaselineTamperedError: If the signature does not match the data/key.
            Callers MUST treat this as a critical security alert (exit code 2).
    """
    try:
        public_key.verify(signature, data)
    except InvalidSignature as exc:
        raise BaselineTamperedError(
            "CRITICAL: Ed25519 signature verification failed. "
            "The baseline may have been tampered with or signed by an untrusted key."
        ) from exc
