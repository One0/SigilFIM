"""Canonical JSON storage and Ed25519 signature envelope for baselines.

Why Canonical JSON?
-------------------
Digital signatures operate on exact byte sequences. If JSON keys were written
in an arbitrary order or with inconsistent whitespace, re-serializing the same
data could produce different bytes and break signature verification.

We enforce canonical JSON (`sort_keys=True, separators=(",", ":")`) so that
signing and verification are 100% deterministic.

Fail-Closed Verification Rule
-----------------------------
`load_and_verify_baseline()` ALWAYS verifies the Ed25519 signature on the raw
file bytes BEFORE parsing JSON. If the `.sig` file is missing or invalid, it
immediately raises `BaselineTamperedError` (exit code 2).
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError

from sigilfim.crypto import sign_bytes, verify_bytes
from sigilfim.exceptions import BaselineTamperedError, StorageError
from sigilfim.models import Baseline


def default_signature_path(baseline_path: Path) -> Path:
    """Return the conventional sidecar signature path (e.g., `baseline.json.sig`)."""
    return Path(f"{baseline_path}.sig")


def serialize_baseline(baseline: Baseline) -> bytes:
    """Serialize a Baseline model into canonical UTF-8 JSON bytes."""
    data = baseline.model_dump(mode="json")
    canonical_json = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return canonical_json.encode("utf-8")


def save_signed_baseline(
    baseline: Baseline,
    baseline_path: Path,
    private_key: Ed25519PrivateKey,
    *,
    signature_path: Path | None = None,
) -> Path:
    """Write canonical `baseline.json` and its Ed25519 signature `.sig` file.

    Returns:
        Path to the written signature file.
    """
    sig_path = signature_path or default_signature_path(baseline_path)
    payload_bytes = serialize_baseline(baseline)
    signature_bytes = sign_bytes(payload_bytes, private_key)

    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        sig_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_bytes(payload_bytes)
        sig_path.write_bytes(signature_bytes)
    except OSError as exc:
        raise StorageError(
            f"Failed to save signed baseline to '{baseline_path}': {exc}"
        ) from exc

    return sig_path


def load_and_verify_baseline(
    baseline_path: Path,
    public_key: Ed25519PublicKey,
    *,
    signature_path: Path | None = None,
) -> Baseline:
    """Verify the Ed25519 signature first (Fail-Closed), then parse the baseline.

    Raises:
        StorageError: If `baseline.json` does not exist or cannot be read.
        BaselineTamperedError: If `.sig` is missing, signature verification fails,
            or the signed payload does not match the Baseline schema.
    """
    if not baseline_path.exists():
        raise StorageError(f"Baseline file not found: '{baseline_path}'")

    sig_path = signature_path or default_signature_path(baseline_path)
    if not sig_path.exists():
        raise BaselineTamperedError(
            f"CRITICAL: Signature file not found at '{sig_path}'. "
            "Refusing to trust an unsigned baseline."
        )

    try:
        payload_bytes = baseline_path.read_bytes()
        signature_bytes = sig_path.read_bytes()
    except OSError as exc:
        raise StorageError(f"Failed to read baseline or signature: {exc}") from exc

    # Step 1 (CRITICAL): Verify Ed25519 signature on raw bytes BEFORE parsing JSON.
    verify_bytes(payload_bytes, signature_bytes, public_key)

    # Step 2: Parse and validate schema only after cryptographic trust is established.
    try:
        return Baseline.model_validate_json(payload_bytes)
    except ValidationError as exc:
        raise StorageError(
            f"Baseline signature was valid, but JSON schema is invalid: {exc}"
        ) from exc
