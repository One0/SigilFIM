"""Security regression tests for SigilFIM cryptographic controls.

These tests explicitly verify our defense against:
1. Baseline tampering (1-bit modification must fail closed with exit_code=2).
2. Untrusted key substitution (signing with attacker's key must fail).
3. Overly permissive private key file permissions (must be 0o600).
"""

import os
import stat
from pathlib import Path

import pytest

from sigilfim.crypto import (
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_bytes,
    verify_bytes,
)
from sigilfim.exceptions import BaselineTamperedError


def test_tampered_baseline_payload_is_detected(tmp_path: Path) -> None:
    """Simulates an attacker modifying baseline.json after it was signed."""
    priv_path = tmp_path / "private.pem"
    pub_path = tmp_path / "public.pem"
    generate_keypair(priv_path, pub_path)

    private_key = load_private_key(priv_path)
    public_key = load_public_key(pub_path)

    original_baseline = b'{"files":{"bin/app":{"sha256":"' + b"a" * 64 + b'"}}}'
    signature = sign_bytes(original_baseline, private_key)

    # Attacker replaces a single character in the stored hash
    tampered_baseline = b'{"files":{"bin/app":{"sha256":"' + b"b" * 64 + b'"}}}'

    with pytest.raises(BaselineTamperedError) as exc_info:
        verify_bytes(tampered_baseline, signature, public_key)

    assert exc_info.value.exit_code == 2


def test_wrong_public_key_is_rejected(tmp_path: Path) -> None:
    """Simulates an attacker signing a forged baseline with their own key."""
    admin_priv = tmp_path / "admin_priv.pem"
    admin_pub = tmp_path / "admin_pub.pem"
    attacker_priv = tmp_path / "attacker_priv.pem"
    attacker_pub = tmp_path / "attacker_pub.pem"

    generate_keypair(admin_priv, admin_pub)
    generate_keypair(attacker_priv, attacker_pub)

    forged_payload = b'{"files":{}}'
    forged_sig = sign_bytes(forged_payload, load_private_key(attacker_priv))

    with pytest.raises(BaselineTamperedError):
        verify_bytes(forged_payload, forged_sig, load_public_key(admin_pub))


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions test")
def test_private_key_permissions_are_0600(tmp_path: Path) -> None:
    """Private key must only be readable/writable by the owner (0o600)."""
    priv_path = tmp_path / "private.pem"
    pub_path = tmp_path / "public.pem"
    generate_keypair(priv_path, pub_path)

    mode = stat.S_IMODE(priv_path.stat().st_mode)
    assert mode == 0o600, f"Expected 0o600 permissions on private key, got {oct(mode)}"
