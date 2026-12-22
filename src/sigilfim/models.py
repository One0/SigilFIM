"""Strongly typed data models for SigilFIM using Pydantic v2.

Why Pydantic?
-------------
File Integrity Monitoring relies on strict data contracts. Pydantic validates
all fields at runtime (e.g., ensuring a SHA-256 hex digest is always exactly
64 lowercase hexadecimal characters) and makes deterministic JSON serialization
straightforward.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# Reusable type alias: a valid SHA-256 hex digest is always 64 hex characters.
Sha256Hex = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64),
]


class ChangeType(StrEnum):
    """Classification of integrity findings detected during a check."""

    MODIFIED = "MODIFIED"                  # File content (SHA-256) or symlink changed
    METADATA_CHANGED = "METADATA_CHANGED"  # File permissions (mode) changed
    ADDED = "ADDED"                        # New file not present in baseline
    DELETED = "DELETED"                    # Baseline file is missing from disk


class FileRecord(BaseModel):
    """Immutable snapshot of a single file's integrity attributes.

    Note for contributors:
        `frozen=True` makes instances immutable (read-only) after creation.
        This prevents accidental mutation during diff comparisons.
    """

    model_config = ConfigDict(frozen=True)

    sha256: Sha256Hex | None = Field(
        default=None,
        description="SHA-256 hex digest of file contents (None for symlinks).",
    )
    size_bytes: int = Field(
        ge=0,
        description="File size in bytes.",
    )
    mode: str = Field(
        pattern=r"^0o[0-7]{3,4}$",
        description="POSIX permission bits formatted as octal string (e.g., '0o644').",
    )
    is_symlink: bool = Field(
        default=False,
        description="True if the entry is a symbolic link (we do not follow symlinks).",
    )
    symlink_target: str | None = Field(
        default=None,
        description="Target path if is_symlink is True; otherwise None.",
    )


class Baseline(BaseModel):
    """Complete integrity baseline for a monitored root directory.

    The keys of `files` are POSIX-normalized relative paths from `root_path`
    (e.g., 'bin/worker.py') so baselines remain portable and predictable.
    """

    model_config = ConfigDict(frozen=True)

    schema_version: str = Field(default="1.0", description="Baseline schema version.")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the baseline was generated.",
    )
    root_path: str = Field(
        min_length=1,
        description="Original root directory path that was scanned.",
    )
    hash_algorithm: str = Field(
        default="sha256",
        description="Cryptographic hash algorithm used for file digests.",
    )
    files: dict[str, FileRecord] = Field(
        default_factory=dict,
        description="Mapping of relative file path -> FileRecord.",
    )


class Finding(BaseModel):
    """A single integrity discrepancy discovered by comparing disk vs. baseline."""

    model_config = ConfigDict(frozen=True)

    path: str = Field(min_length=1, description="Relative path of the affected file.")
    change_type: ChangeType = Field(description="Category of detected change.")
    expected: FileRecord | None = Field(
        default=None,
        description="Record from the signed baseline (None if file was ADDED).",
    )
    actual: FileRecord | None = Field(
        default=None,
        description="Current record observed on disk (None if file was DELETED).",
    )


class CheckReport(BaseModel):
    """Structured result of an integrity verification run (`sigilfim check`)."""

    model_config = ConfigDict(frozen=True)

    root_path: str = Field(min_length=1, description="Directory that was checked.")
    baseline_path: str = Field(min_length=1, description="Baseline file used.")
    public_key_fingerprint: str = Field(
        min_length=1,
        description="Fingerprint of the Ed25519 public key that verified the baseline.",
    )
    checked_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp of the integrity check.",
    )
    total_files_scanned: int = Field(
        ge=0,
        description="Number of files/symlinks currently observed on disk.",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Sorted list of detected integrity discrepancies.",
    )

    @property
    def is_clean(self) -> bool:
        """Return True if zero integrity discrepancies were found."""
        return len(self.findings) == 0

    @property
    def exit_code(self) -> int:
        """Return CI/CD-friendly exit code: 0 (clean) or 1 (drift detected)."""
        return 0 if self.is_clean else 1
