"""Domain-specific exception hierarchy for SigilFIM.

Why custom exceptions?
----------------------
Instead of letting raw Python exceptions (like `OSError` or `ValueError`) leak
directly to the CLI, we wrap them in meaningful domain exceptions. This allows
the CLI layer to translate each failure mode into a predictable, CI/CD-friendly
exit code:
  - 0: Clean (no drift detected)
  - 1: File drift detected (handled via CheckReport, not an exception)
  - 2: Critical security error (e.g., BaselineTamperedError)
  - 3: Operational/configuration error (e.g., KeyError, IOError)
"""


class SigilFIMError(Exception):
    """Base exception for all SigilFIM errors."""

    exit_code: int = 3


class CryptoError(SigilFIMError):
    """Raised when a cryptographic operation (key loading, signing) fails."""

    exit_code: int = 3


class BaselineTamperedError(CryptoError):
    """Raised when Ed25519 signature verification of a baseline fails.

    Security Note:
        This is a CRITICAL security event. It indicates either that the
        baseline file was modified after signing, the signature file was
        corrupted, or the wrong public key was supplied.
    """

    exit_code: int = 2


class StorageError(SigilFIMError):
    """Raised when reading or writing baseline/signature files fails."""

    exit_code: int = 3
