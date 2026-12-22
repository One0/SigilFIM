"""Pure diff engine for comparing a signed baseline against current disk state.

Architectural Note for New Contributors
---------------------------------------
Notice that this module performs ZERO filesystem I/O and ZERO cryptography.
It is a pure function: given the same two dictionaries, it always returns the
exact same sorted list of `Finding` objects. Pure domain functions are trivial
to reason about, debug, and unit-test with 100% branch coverage.
"""

from __future__ import annotations

from sigilfim.models import ChangeType, FileRecord, Finding


def compare_states(
    baseline_files: dict[str, FileRecord],
    current_files: dict[str, FileRecord],
) -> list[Finding]:
    """Compare expected baseline records with current disk records.

    Classification priority for files present in both states:
    1. If content (`sha256`) or symlink status/target changed -> `MODIFIED`
    2. Else if POSIX permissions (`mode`) changed -> `METADATA_CHANGED`
    3. Otherwise -> file is intact (no finding emitted).

    Returns:
        List of `Finding` objects sorted lexicographically by file path.
    """
    findings: list[Finding] = []
    all_paths = sorted(set(baseline_files.keys()) | set(current_files.keys()))

    for path in all_paths:
        expected = baseline_files.get(path)
        actual = current_files.get(path)

        if expected is None and actual is not None:
            findings.append(
                Finding(
                    path=path,
                    change_type=ChangeType.ADDED,
                    expected=None,
                    actual=actual,
                )
            )
            continue

        if expected is not None and actual is None:
            findings.append(
                Finding(
                    path=path,
                    change_type=ChangeType.DELETED,
                    expected=expected,
                    actual=None,
                )
            )
            continue

        # Both expected and actual exist (type-narrowing guard for mypy --strict).
        if expected is not None and actual is not None:
            content_changed = (
                expected.sha256 != actual.sha256
                or expected.is_symlink != actual.is_symlink
                or expected.symlink_target != actual.symlink_target
            )
            if content_changed:
                findings.append(
                    Finding(
                        path=path,
                        change_type=ChangeType.MODIFIED,
                        expected=expected,
                        actual=actual,
                    )
                )
            elif expected.mode != actual.mode:
                findings.append(
                    Finding(
                        path=path,
                        change_type=ChangeType.METADATA_CHANGED,
                        expected=expected,
                        actual=actual,
                    )
                )

    return findings
